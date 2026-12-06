<?php

declare(strict_types=1);

namespace Cico\Ussd;

/**
 * CICO *USSD# for servers: ask a customer to pay, and read whether they have. It logs nothing:
 * not the key, a phone, an email or a body.
 *
 *     $cico = new \Cico\Ussd\Client(getenv('CICO_SECRET_KEY'));
 *     $request = $cico->createPaymentRequest(['phone' => '+251911223344', 'amount' => '250', 'currency' => 'ETB', 'order' => '1042']);
 *     $status = $cico->status($request['scope']);
 */
final class Client
{
    public const API_BASE = 'https://api.ussd.cico.cash';

    /** @var callable(string, string, array<string, string>, ?string): array{0: int, 1: string} */
    private $transport;
    private string $baseUrl;

    /**
     * @param string        $secretKey `sk_live_...` or `sk_test_...` from the console's API keys. Server only.
     * @param callable|null $transport For tests: `fn (string $method, string $url, array $headers, ?string $body): array{int, string}`.
     */
    public function __construct(private readonly string $secretKey, ?callable $transport = null, string $baseUrl = self::API_BASE)
    {
        if (preg_match('/^sk_(live|test)_[A-Za-z0-9_-]{43}$/', $secretKey) !== 1) {
            throw new CicoException('bad_key', 0, 'a secret key (sk_...) from the console');
        }
        $this->transport = $transport ?? self::curl(...);
        $this->baseUrl = rtrim($baseUrl, '/');
    }

    /** Is this a test key? Its payments move no money. */
    public function isTest(): bool
    {
        return str_starts_with($this->secretKey, 'sk_test_');
    }

    /**
     * The body of POST /v1/payment_requests: what was given and nothing else.
     *
     * Beyond the amount: `items` (up to 50 of `['name' => ..., 'quantity' => 2, 'unit_amount' => '60.00', 'sku' => ...]`,
     * shown to the customer without the sku), `subtotal`, `tax`, `shipping`, `discount` (decimal strings; when given
     * they must add up to `amount`), `metadata` (yours alone: up to 20 string keys and values) and `customer_reference`.
     * `idempotency_key` is not part of the body: it is sent as a header.
     *
     * @param array<string, mixed> $input
     * @throws CicoException on what the API would refuse anyway
     */
    public static function paymentRequestBody(array $input): string
    {
        $phone = (string) ($input['phone'] ?? '');
        $email = (string) ($input['email'] ?? '');
        if ($phone === '' && $email === '') {
            throw new CicoException('bad_target', 0, 'give a phone number or an email');
        }
        $amount = $input['amount'] ?? null;
        if (!is_string($amount) || preg_match('/^\d+(\.\d{1,4})?$/', $amount) !== 1 || (float) $amount <= 0) {
            throw new CicoException('bad_amount', 0, 'amount: a string of digits with an optional decimal part, more than zero');
        }
        $currency = $input['currency'] ?? null;
        if (!is_string($currency) || preg_match('/^[A-Za-z]{3}$/', $currency) !== 1) {
            throw new CicoException('bad_currency', 0, 'currency: three letters');
        }
        $body = ['amount' => $amount, 'currency' => strtoupper($currency)];
        foreach (['phone', 'email', 'order', 'note', 'merchant'] as $key) {
            if (isset($input[$key]) && (string) $input[$key] !== '') {
                $body[$key] = (string) $input[$key];
            }
        }
        if (!empty($input['accounts']) && is_array($input['accounts'])) {
            $body['accounts'] = array_values(array_map('strval', $input['accounts']));
        }
        if (!empty($input['items']) && is_array($input['items'])) {
            $body['items'] = [];
            foreach ($input['items'] as $item) {
                $line = ['name' => (string) ($item['name'] ?? ''), 'quantity' => $item['quantity'] ?? 0, 'unit_amount' => (string) ($item['unit_amount'] ?? '')];
                if (isset($item['sku']) && (string) $item['sku'] !== '') {
                    $line['sku'] = (string) $item['sku'];
                }
                $body['items'][] = $line;
            }
        }
        foreach (['subtotal', 'tax', 'shipping', 'discount', 'customer_reference'] as $key) {
            if (isset($input[$key]) && (string) $input[$key] !== '') {
                $body[$key] = (string) $input[$key];
            }
        }
        if (!empty($input['metadata']) && is_array($input['metadata'])) {
            $body['metadata'] = array_map('strval', $input['metadata']);
        }
        return (string) json_encode($body, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    }

    /**
     * Asks a customer to pay. The answer is the same whether or not they use CICO; you are never
     * shown their accounts. `url` is for a customer who may not have the app.
     *
     * With `idempotency_key` (1 to 128 visible characters), a retry within a day returns the
     * first request instead of making another.
     *
     * @param array<string, mixed> $input
     * @return array{id: string, scope: string, url: string}
     * @throws CicoException
     */
    public function createPaymentRequest(array $input): array
    {
        $idempotencyKey = isset($input['idempotency_key']) ? (string) $input['idempotency_key'] : null;
        if ($idempotencyKey !== null && preg_match('/^[\x21-\x7e]{1,128}$/', $idempotencyKey) !== 1) {
            throw new CicoException('bad_idempotency_key', 0, 'idempotency_key: 1 to 128 visible characters');
        }
        $data = $this->call('POST', '/v1/payment_requests', self::paymentRequestBody($input), true, $idempotencyKey);
        if (!is_string($data['id'] ?? null) || !is_string($data['scope'] ?? null) || !is_string($data['url'] ?? null)) {
            throw new CicoException('bad_answer', 0, "CICO's answer was not a payment request");
        }
        return ['id' => $data['id'], 'scope' => $data['scope'], 'url' => $data['url']];
    }

    /**
     * One of your requests, whole: `id`, `status` ("open", "paid", "failed", "expired"), `amount`,
     * `currency`, `order`, `note`, `items`, `subtotal`, `tax`, `shipping`, `discount`, `metadata`,
     * `customer_reference`, `created_ms`, `expires_ms`, `paid_ms`, `reference`, `fee`, `service`,
     * `test`, `targeted`, `scope`, `url`. The same array is the `data` of every
     * `payment_request.*` webhook. Nothing about the customer is in it.
     *
     * @return array<string, mixed>
     * @throws CicoException
     */
    public function retrievePaymentRequest(string $id): array
    {
        if (preg_match('/^[a-z0-9]{1,40}$/', $id) !== 1) {
            throw new CicoException('bad_id', 0, 'id: the id a payment request answered with');
        }
        $data = $this->call('GET', '/v1/payment_requests/' . $id, null, true);
        if (!is_string($data['id'] ?? null) || !is_string($data['status'] ?? null)) {
            throw new CicoException('bad_answer', 0, "CICO's answer was not a payment request");
        }
        return $data;
    }

    /**
     * Whether the payment named by `$scope` has been made: `state` is "open" or "paid", with
     * `evidence`, `amount`, `currency`, `reference` and `at_ms` once paid. A public route: the
     * key is not sent.
     *
     * @return array<string, mixed>
     * @throws CicoException
     */
    public function status(string $scope): array
    {
        if (preg_match('/^[0-9a-f]{64}$/', $scope) !== 1) {
            throw new CicoException('bad_scope', 0, 'scope: the 64 hex characters a payment request answered with');
        }
        $data = $this->call('GET', '/status/' . $scope, null, false);
        if (!in_array($data['state'] ?? null, ['open', 'paid'], true)) {
            throw new CicoException('bad_answer', 0, "CICO's answer was not a status");
        }
        return $data;
    }

    /** @return array<string, mixed> */
    private function call(string $method, string $path, ?string $body, bool $withKey, ?string $idempotencyKey = null): array
    {
        $headers = ['accept' => 'application/json'];
        if ($body !== null) {
            $headers['content-type'] = 'application/json';
        }
        if ($withKey) {
            $headers['authorization'] = 'Bearer ' . $this->secretKey;
        }
        if ($idempotencyKey !== null) {
            $headers['idempotency-key'] = $idempotencyKey;
        }
        try {
            [$status, $text] = ($this->transport)($method, $this->baseUrl . $path, $headers, $body);
        } catch (CicoException $e) {
            throw $e;
        } catch (\Throwable $e) {
            // Nothing of the failure is passed on: it could carry the request.
            throw new CicoException('network', 0, 'no answer from CICO');
        }
        $data = json_decode((string) $text, true);
        if (!is_array($data)) {
            $data = [];
        }
        if ($status < 200 || $status > 299) {
            $code = is_string($data['error'] ?? null) ? $data['error'] : 'http_' . $status;
            $message = is_string($data['message'] ?? null) ? $data['message'] : 'CICO answered ' . $status;
            throw new CicoException($code, (int) $status, $message);
        }
        return $data;
    }

    /**
     * @param array<string, string> $headers
     * @return array{0: int, 1: string}
     */
    private static function curl(string $method, string $url, array $headers, ?string $body): array
    {
        $lines = [];
        foreach ($headers as $name => $value) {
            $lines[] = $name . ': ' . $value;
        }
        $ch = curl_init($url);
        if ($ch === false) {
            throw new CicoException('network', 0, 'no answer from CICO');
        }
        curl_setopt_array($ch, [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_HTTPHEADER => $lines,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT => 10,
            CURLOPT_TIMEOUT => 15,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
        ]);
        if ($body !== null) {
            curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
        }
        $text = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        curl_close($ch);
        if (!is_string($text)) {
            throw new CicoException('network', 0, 'no answer from CICO');
        }
        return [$status, $text];
    }
}
