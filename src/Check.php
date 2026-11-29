<?php

declare(strict_types=1);

namespace PHPMailerDiagnose;

/**
 * The outcome of one diagnostic step.
 */
final class Check implements \JsonSerializable
{
    public const OK = 'ok';
    public const INFO = 'info';
    public const WARN = 'warn';
    public const FAIL = 'fail';
    public const SKIP = 'skip';

    /** @var string */
    public $name;
    /** @var string */
    public $status;
    /** @var string */
    public $message;
    /** @var string[] */
    public $hints;

    /** @var string The name in the current language */
    public $label;

    /**
     * @param string[] $hints
     */
    public function __construct(string $name, string $status, string $message, array $hints = [])
    {
        $this->name = $name;
        $this->label = Translator::t($name);
        $this->status = $status;
        $this->message = $message;
        $this->hints = array_values(array_unique(array_filter($hints)));
    }

    public static function ok(string $name, string $message, array $hints = []): self
    {
        return new self($name, self::OK, $message, $hints);
    }

    public static function info(string $name, string $message, array $hints = []): self
    {
        return new self($name, self::INFO, $message, $hints);
    }

    public static function warn(string $name, string $message, array $hints = []): self
    {
        return new self($name, self::WARN, $message, $hints);
    }

    public static function fail(string $name, string $message, array $hints = []): self
    {
        return new self($name, self::FAIL, $message, $hints);
    }

    public static function skip(string $name, string $message): self
    {
        return new self($name, self::SKIP, $message);
    }

    public function isFailure(): bool
    {
        return self::FAIL === $this->status;
    }

    #[\ReturnTypeWillChange]
    public function jsonSerialize()
    {
        return [
            'name' => $this->name,
            'label' => $this->label,
            'status' => $this->status,
            'message' => $this->message,
            'hints' => $this->hints,
        ];
    }
}
