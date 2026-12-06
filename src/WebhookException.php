<?php

declare(strict_types=1);

namespace Cico\Ussd;

/** A webhook that must not be acted on. `$errorCode`: "missing", "malformed", "stale" or "bad_signature". */
class WebhookException extends \RuntimeException
{
    public function __construct(public readonly string $errorCode, string $message)
    {
        parent::__construct($message);
    }
}
