<?php

declare(strict_types=1);

namespace Cico\Ussd;

/**
 * Webhook verification. CICO signs `X-Cico-Signature: sha256=<hex HMAC-SHA256 of
 * "{X-Cico-Timestamp}.{raw body}">` with the webhook's secret; the timestamp is in milliseconds.
 */
final class Webhook
{
    /** A webhook older or newer than this is refused: five minutes. */
    public const TOLERANCE_MS = 300000;

    /**
     * Checks a webhook and returns its event (`id`, `event`, `created_ms`, `data`), or throws.
     * `$rawBody` must be the body exactly as received (`file_get_contents('php://input')`).
     * The same event can arrive twice: remember its `id`.
     *
     * @return array{id: string, event: string, created_ms: int, data: array<string, mixed>}
     * @throws WebhookException
     */
    public static function verify(string $rawBody, ?string $signature, ?string $timestamp, string $secret, int $toleranceMs = self::TOLERANCE_MS, ?int $nowMs = null): array
    {
        $signature = trim((string) $signature);
        $timestamp = trim((string) $timestamp);
        if ($secret === '' || $signature === '' || $timestamp === '') {
            throw new WebhookException('missing', 'the secret, the signature or the timestamp is missing');
        }
        if (preg_match('/^\d{10,16}$/', $timestamp) !== 1 || preg_match('/^sha256=[0-9a-f]{64}$/', $signature) !== 1) {
            throw new WebhookException('malformed', 'the signature or the timestamp is not what CICO sends');
        }
        $want = 'sha256=' . hash_hmac('sha256', $timestamp . '.' . $rawBody, $secret);
        // The signature first, in constant time.
        if (!hash_equals($want, $signature)) {
            throw new WebhookException('bad_signature', 'the signature does not match');
        }
        $now = $nowMs ?? (int) round(microtime(true) * 1000);
        if (abs($now - (int) $timestamp) > $toleranceMs) {
            throw new WebhookException('stale', 'the timestamp is too old or too new');
        }
        $event = json_decode($rawBody, true);
        if (!is_array($event) || !is_string($event['id'] ?? null) || !is_string($event['event'] ?? null) || !is_array($event['data'] ?? null)) {
            throw new WebhookException('malformed', 'the body is not an event');
        }
        $event['created_ms'] = (int) ($event['created_ms'] ?? 0);
        return $event;
    }
}
