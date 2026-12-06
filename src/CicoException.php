<?php

declare(strict_types=1);

namespace Cico\Ussd;

/**
 * The API refused, or could not be reached. `$errorCode` is the API's `error` ("bad_key",
 * "no_accounts", "rate_limited"...) or "network"; `$status` its HTTP status (0 with no answer).
 */
class CicoException extends \RuntimeException
{
    public function __construct(public readonly string $errorCode, public readonly int $status, string $message)
    {
        parent::__construct($message);
    }
}
