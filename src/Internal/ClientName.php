<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Internal;

/**
 * The one rule for a client name the consent page shows, shared by DCR and
 * CIMD: the name is the client's own claim, so nothing in it may reorder,
 * hide or break the text around it, and it must render as something.
 *
 * @internal
 */
final class ClientName
{
    /**
     * Fails closed: invalid UTF-8 makes the `/u` patterns fail, and any PCRE
     * error counts as not displayable.
     */
    public static function isDisplayable(string $name): bool
    {
        // Refused: C0/C1 controls (Cc), line and paragraph separators
        // (Zl, Zp), Hangul fillers (blank letters, class Lo) and format
        // characters (Cf) except ZWNJ (U+200C, Persian) and ZWJ (U+200D,
        // emoji sequences). preg_match false (an error) is not 0: refused.
        if (preg_match('/[\p{Cc}\p{Zl}\p{Zp}\x{115F}\x{1160}\x{3164}\x{FFA0}]|(?![\x{200C}\x{200D}])\p{Cf}/u', $name) !== 0) {
            return false;
        }

        // A name made only of spaces, combining marks (variation selectors,
        // CGJ included), joiners or the blank braille pattern would render as
        // nothing next to "wants access".
        return preg_match('/[^\p{Z}\p{M}\x{200C}\x{200D}\x{2800}]/u', $name) === 1;
    }
}
