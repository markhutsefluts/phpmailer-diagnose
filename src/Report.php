<?php

declare(strict_types=1);

namespace PHPMailerDiagnose;

/**
 * An ordered list of checks, with plain-text and JSON output.
 */
final class Report implements \JsonSerializable
{
    /** @var Check[] */
    private $checks = [];

    /** @var string[] SMTP conversation, with credentials masked */
    private $transcript = [];

    public function add(Check $check): Check
    {
        $this->checks[] = $check;

        return $check;
    }

    /**
     * @return Check[]
     */
    public function checks(): array
    {
        return $this->checks;
    }

    /**
     * @param string[] $lines
     */
    public function setTranscript(array $lines): void
    {
        $this->transcript = $lines;
    }

    /**
     * @return string[]
     */
    public function transcript(): array
    {
        return $this->transcript;
    }

    public function hasFailures(): bool
    {
        foreach ($this->checks as $check) {
            if ($check->isFailure()) {
                return true;
            }
        }

        return false;
    }

    public function firstFailure(): ?Check
    {
        foreach ($this->checks as $check) {
            if ($check->isFailure()) {
                return $check;
            }
        }

        return null;
    }

    public function toText(bool $color = false, bool $withTranscript = false): string
    {
        $symbols = [
            Check::OK => ['✔', '32'],
            Check::INFO => ['ℹ', '36'],
            Check::WARN => ['⚠', '33'],
            Check::FAIL => ['✘', '31'],
            Check::SKIP => ['–', '90'],
        ];
        $width = 0;
        foreach ($this->checks as $check) {
            $width = max($width, mb_strlen($check->label));
        }
        $out = '';
        foreach ($this->checks as $check) {
            [$symbol, $code] = $symbols[$check->status];
            if ($color) {
                $symbol = "\033[{$code}m{$symbol}\033[0m";
            }
            $name = $check->label . str_repeat(' ', $width - mb_strlen($check->label));
            $out .= "{$symbol} {$name}  {$check->message}\n";
            foreach ($check->hints as $hint) {
                $out .= str_repeat(' ', $width + 4) . '→ ' . $hint . "\n";
            }
        }
        $failure = $this->firstFailure();
        $out .= "\n";
        if (null === $failure) {
            $out .= Translator::t('No problems found.') . "\n";
        } else {
            $out .= Translator::t('First problem: {step}. Fix that first; later steps depend on it.', ['step' => $failure->label]) . "\n";
        }
        if ($withTranscript && $this->transcript) {
            $out .= "\n" . Translator::t('SMTP transcript (credentials masked):') . "\n";
            foreach ($this->transcript as $line) {
                $out .= '  ' . $line . "\n";
            }
        }

        return $out;
    }

    #[\ReturnTypeWillChange]
    public function jsonSerialize()
    {
        return [
            'ok' => !$this->hasFailures(),
            'language' => Translator::language(),
            'checks' => $this->checks,
            'transcript' => $this->transcript,
        ];
    }
}
