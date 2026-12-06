# CICO Pay for PHP

Ask a customer to pay, read whether they have, and verify the webhook that says so. PHP 8.1 or
later with curl and json; no other dependencies.

```sh
composer require cicocash/cicopay
```

```php
$cico = new \Cico\Ussd\Client(getenv('CICO_SECRET_KEY'));

$request = $cico->createPaymentRequest(['phone' => '+251911223344', 'amount' => '250', 'currency' => 'ETB', 'order' => '1042']);
// $request['url']: show it if the customer may not have CICO. $request['scope']: keep it with the order.

$status = $cico->status($request['scope']);   // ['state' => 'open' | 'paid', 'amount' => ..., ...]

// In your webhook route:
$event = \Cico\Ussd\Webhook::verify(file_get_contents('php://input'), $_SERVER['HTTP_X_CICO_SIGNATURE'] ?? null, $_SERVER['HTTP_X_CICO_TIMESTAMP'] ?? null, getenv('CICO_WEBHOOK_SECRET'));
if ($event['event'] === 'order.paid') { fulfil($event['data']['order']); }
```

- A `phone` or an `email`; optionally `note`, `accounts` (receiving account ids), `merchant`.
- The order too: `items` (`['name' => ..., 'quantity' => 2, 'unit_amount' => '60.00', 'sku' => ...]`),
  `subtotal`, `tax`, `shipping`, `discount` (they must add up to `amount`), `metadata`,
  `customer_reference`, and `idempotency_key` for safe retries.
- `retrievePaymentRequest($id)` returns the whole request, which is also the `data` of
  `payment_request.paid`, `.failed` and `.expired` webhooks. Nothing about the customer is in it.
- `verify` compares in constant time and refuses timestamps more than five minutes off. It
  throws `WebhookException` (`errorCode`: `missing`, `malformed`, `bad_signature`, `stale`).
  The same event can arrive twice: remember its `id`.
- API failures throw `CicoException` with `errorCode` and `status`. Nothing is logged.

Tests: `php tests/run.php`. Linted and run in CI (`.github/workflows/sdk-checks.yml`).
