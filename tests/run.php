<?php

/**
 * Plain checks, no framework: `php tests/run.php`. The webhook in tests/webhook.json is one CICO's
 * own signing code made, with a made-up secret.
 */

declare(strict_types=1);

use Cico\Ussd\CicoException;
use Cico\Ussd\Client;
use Cico\Ussd\Webhook;
use Cico\Ussd\WebhookException;

foreach (['CicoException', 'WebhookException', 'Webhook', 'Client'] as $class) {
    require __DIR__ . '/../src/' . $class . '.php';
}

$failed = 0;
$ran = 0;
function check(string $what, bool $ok): void
{
    global $failed, $ran;
    $ran++;
    if (!$ok) {
        $failed++;
        fwrite(STDERR, "FAIL: $what\n");
    }
}
/** The error code a call is refused with, or '' when it is not refused. */
function refusal(callable $run): string
{
    try {
        $run();
    } catch (CicoException | WebhookException $e) {
        return $e->errorCode;
    }
    return '';
}

$hook = json_decode((string) file_get_contents(__DIR__ . '/webhook.json'), true);
$at = (int) $hook['timestamp'];
$verify = fn (string $body, ?string $sig, ?string $ts, string $secret, ?int $now) => Webhook::verify($body, $sig, $ts, $secret, Webhook::TOLERANCE_MS, $now);

// A webhook signed by the Worker is accepted and read.
$event = $verify($hook['body'], $hook['signature'], $hook['timestamp'], $hook['secret'], $at + 1000);
check('event name', $event['event'] === 'payment_request.paid');
check('event id', $event['id'] === 'evt_abcdefghjkmnpqrstuvw');
check('event data', $event['data']['order'] === '1042' && $event['data']['amount'] === '250.00' && $event['data']['currency'] === 'ETB');
// The whole request rides in it: its lines and totals, what was attached, and nothing about the customer.
$r = $event['data'];
check('event request', $r['status'] === 'paid' && $r['reference'] === 'DK12AB99X' && $r['fee'] === '2.50' && $r['paid_ms'] === 1794399998000 && $r['test'] === false && $r['targeted'] === true);
check('event items', count($r['items']) === 2 && $r['items'][0] === ['name' => 'Macchiato', 'quantity' => 2, 'unit_amount' => '60.00', 'sku' => 'MAC-1']);
check('event totals', [$r['subtotal'], $r['tax'], $r['shipping'], $r['discount']] === ['220.00', '33.00', '7.00', '10.00'] && $r['metadata'] === ['woo_order_id' => '881'] && $r['service']['name'] === 'telebirr');
foreach (['phone', 'email', 'payer', 'holder'] as $never) {
    check('event has no ' . $never, !str_contains($hook['body'], $never));
}

// A tampered body, another secret and a moved timestamp are refused.
check('tampered body', refusal(fn () => $verify(str_replace('"250.00"', '"2.50"', $hook['body']), $hook['signature'], $hook['timestamp'], $hook['secret'], $at)) === 'bad_signature');
check('trailing byte', refusal(fn () => $verify($hook['body'] . ' ', $hook['signature'], $hook['timestamp'], $hook['secret'], $at)) === 'bad_signature');
check('other secret', refusal(fn () => $verify($hook['body'], $hook['signature'], $hook['timestamp'], 'whsec_other', $at)) === 'bad_signature');
check('moved timestamp', refusal(fn () => $verify($hook['body'], $hook['signature'], (string) ($at + 1), $hook['secret'], $at)) === 'bad_signature');

// A stale timestamp is refused, five minutes either way.
check('stale, late', refusal(fn () => $verify($hook['body'], $hook['signature'], $hook['timestamp'], $hook['secret'], $at + 300001)) === 'stale');
check('stale, early', refusal(fn () => $verify($hook['body'], $hook['signature'], $hook['timestamp'], $hook['secret'], $at - 300001)) === 'stale');
check('stale, now', refusal(fn () => $verify($hook['body'], $hook['signature'], $hook['timestamp'], $hook['secret'], null)) === 'stale');
check('fresh at the edge', refusal(fn () => $verify($hook['body'], $hook['signature'], $hook['timestamp'], $hook['secret'], $at + 300000)) === '');

// Something missing or malformed.
check('no signature', refusal(fn () => $verify($hook['body'], null, $hook['timestamp'], $hook['secret'], $at)) === 'missing');
check('no secret', refusal(fn () => $verify($hook['body'], $hook['signature'], $hook['timestamp'], '', $at)) === 'missing');
check('bare hex', refusal(fn () => $verify($hook['body'], substr($hook['signature'], 7), $hook['timestamp'], $hook['secret'], $at)) === 'malformed');
check('timestamp words', refusal(fn () => $verify($hook['body'], $hook['signature'], 'yesterday', $hook['secret'], $at)) === 'malformed');

// The request body: what was given and nothing else.
check('body, phone', json_decode(Client::paymentRequestBody(['phone' => '+251911223344', 'amount' => '250', 'currency' => 'etb']), true) === ['amount' => '250', 'currency' => 'ETB', 'phone' => '+251911223344']);
check('body, all', json_decode(Client::paymentRequestBody(['email' => 'a@example.com', 'amount' => '99.50', 'currency' => 'ETB', 'order' => '1042', 'note' => 'ሰላም', 'accounts' => ['ma_one'], 'merchant' => 'abebe-kiosk', 'phone' => '']), true)
    === ['amount' => '99.50', 'currency' => 'ETB', 'email' => 'a@example.com', 'order' => '1042', 'note' => 'ሰላም', 'merchant' => 'abebe-kiosk', 'accounts' => ['ma_one']]);
check('no target', refusal(fn () => Client::paymentRequestBody(['amount' => '250', 'currency' => 'ETB'])) === 'bad_target');
foreach (['0', '12,5', '-1', '', 250] as $amount) {
    check('bad amount ' . $amount, refusal(fn () => Client::paymentRequestBody(['phone' => '0911223344', 'amount' => $amount, 'currency' => 'ETB'])) === 'bad_amount');
}
check('bad currency', refusal(fn () => Client::paymentRequestBody(['phone' => '0911223344', 'amount' => '1', 'currency' => 'birr'])) === 'bad_currency');

// The client: what it sends, and what it makes of the answers.
$key = 'sk_live_' . str_repeat('a', 43);
$scope = str_repeat('9f2c', 16);
$calls = [];
$server = function (int $status, string $answer) use (&$calls, $key): Client {
    return new Client($key, function (string $method, string $url, array $headers, ?string $body) use (&$calls, $status, $answer): array {
        $calls[] = [$method, $url, $headers, $body];
        return [$status, $answer];
    });
};

$made = $server(202, '{"id":"k7m2p9x4a8b3c6d5e2f7","scope":"' . $scope . '","url":"https://ussd.cico.cash/k/k7m2p9x4a8b3c6d5e2f7"}')
    ->createPaymentRequest(['phone' => '+251911223344', 'amount' => '250', 'currency' => 'ETB', 'order' => '1042']);
check('created', $made === ['id' => 'k7m2p9x4a8b3c6d5e2f7', 'scope' => $scope, 'url' => 'https://ussd.cico.cash/k/k7m2p9x4a8b3c6d5e2f7']);
check('create call', $calls[0][0] === 'POST' && $calls[0][1] === 'https://api.ussd.cico.cash/v1/payment_requests' && $calls[0][2]['authorization'] === 'Bearer ' . $key);
check('create body', json_decode((string) $calls[0][3], true) === ['amount' => '250', 'currency' => 'ETB', 'phone' => '+251911223344', 'order' => '1042']);

$calls = [];
$status = $server(200, '{"state":"paid","evidence":"message","amount":"250.00","currency":"ETB","reference":"DK12AB99X","at_ms":1794399998000}')->status($scope);
check('status', $status['state'] === 'paid' && $status['amount'] === '250.00');
check('status call has no key', $calls[0][1] === 'https://api.ussd.cico.cash/status/' . $scope && !isset($calls[0][2]['authorization']));
check('status wants a scope', refusal(fn () => $server(200, '{}')->status('../v1/payment_requests')) === 'bad_scope');

foreach ([[401, '{"error":"bad_key","message":"a secret key is required"}', 'bad_key'], [429, '{"error":"rate_limited"}', 'rate_limited'], [502, '<html>', 'http_502']] as [$http, $answer, $code]) {
    try {
        $server($http, $answer)->createPaymentRequest(['phone' => '+251911223344', 'amount' => '250', 'currency' => 'ETB']);
        check("refused $http", false);
    } catch (CicoException $e) {
        check("refused $http", $e->errorCode === $code && $e->status === $http && !str_contains($e->getMessage(), $key) && !str_contains($e->getMessage(), '251911223344'));
    }
}
$offline = new Client($key, function () use ($key): array {
    throw new \RuntimeException('connect failed for Bearer ' . $key);
});
try {
    $offline->createPaymentRequest(['phone' => '+251911223344', 'amount' => '250', 'currency' => 'ETB']);
    check('offline', false);
} catch (CicoException $e) {
    check('offline', $e->errorCode === 'network' && $e->status === 0 && !str_contains($e->getMessage(), $key));
}
// A rich request: lines, totals and notes as the API names them; the idempotency key as a header.
$rich = ['phone' => '+251911223344', 'amount' => '250', 'currency' => 'ETB', 'order' => '1042', 'note' => '2 macchiato, 1 cake',
    'items' => [['name' => 'Macchiato', 'quantity' => 2, 'unit_amount' => '60.00', 'sku' => 'MAC-1'], ['name' => 'Cake', 'quantity' => 1, 'unit_amount' => '100']],
    'subtotal' => '220.00', 'tax' => '33', 'shipping' => '7.00', 'discount' => '10', 'metadata' => ['cart' => 'c_991'], 'customer_reference' => 'cust_55', 'idempotency_key' => 'order-1042'];
check('rich body', json_decode(Client::paymentRequestBody($rich), true) === ['amount' => '250', 'currency' => 'ETB', 'phone' => '+251911223344', 'order' => '1042', 'note' => '2 macchiato, 1 cake',
    'items' => [['name' => 'Macchiato', 'quantity' => 2, 'unit_amount' => '60.00', 'sku' => 'MAC-1'], ['name' => 'Cake', 'quantity' => 1, 'unit_amount' => '100']],
    'subtotal' => '220.00', 'tax' => '33', 'shipping' => '7.00', 'discount' => '10', 'customer_reference' => 'cust_55', 'metadata' => ['cart' => 'c_991']]);
$calls = [];
$server(202, '{"id":"k7m2p9x4a8b3c6d5e2f7","scope":"' . $scope . '","url":"https://ussd.cico.cash/k/k7m2p9x4a8b3c6d5e2f7"}')->createPaymentRequest($rich);
check('idempotency header', ($calls[0][2]['idempotency-key'] ?? '') === 'order-1042' && !str_contains((string) $calls[0][3], 'idempotency'));
check('bad idempotency key', refusal(fn () => $server(202, '{}')->createPaymentRequest(['idempotency_key' => 'has space'] + $rich)) === 'bad_idempotency_key');

// A request is retrieved whole, with the secret key, by its id only.
$calls = [];
$stored = json_decode($hook['body'], true)['data'];
$got = $server(200, (string) json_encode($stored))->retrievePaymentRequest('k7m2p9x4a8b3c6d5e2f7');
check('retrieved', $got === $stored && $got['status'] === 'paid');
check('retrieve call', $calls[0][0] === 'GET' && $calls[0][1] === 'https://api.ussd.cico.cash/v1/payment_requests/k7m2p9x4a8b3c6d5e2f7' && $calls[0][2]['authorization'] === 'Bearer ' . $key);
check('retrieve wants an id', refusal(fn () => $server(200, '{}')->retrievePaymentRequest('../orders')) === 'bad_id');
check('another account', refusal(fn () => $server(404, '{"error":"not_found"}')->retrievePaymentRequest('abc')) === 'not_found');

check('publishable key refused', refusal(fn () => new Client('pk_live_' . str_repeat('a', 43))) === 'bad_key');
check('test key', (new Client('sk_test_' . str_repeat('a', 43)))->isTest() && !(new Client($key))->isTest());

echo $failed === 0 ? "OK ($ran checks)\n" : "$failed of $ran checks failed\n";
exit($failed === 0 ? 0 : 1);
