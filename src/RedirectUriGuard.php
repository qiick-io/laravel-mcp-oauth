<?php

declare(strict_types=1);

namespace Qiick\McpOAuth;

use Illuminate\Support\Str;
use InvalidArgumentException;
use Laravel\Passport\Client;
use League\Uri\UriString;
use LogicException;
use Qiick\McpOAuth\Data\ParsedRedirectUriData;
use Qiick\McpOAuth\Internal\BlockedHostCatalog;
use Throwable;

/**
 * Redirect URI and blocked-host rules: League Uri only, ASCII registered hosts,
 * UTS #46 nontransitional STD3 for admin input, exact or subdomain block.
 * One canonical parse feeds registration, scheme, hostOf and blocklist checks. Fragment, backslash and
 * userinfo are refused.
 * http(s) always requires a non-empty authority host. Redirects refuse
 * ambiguous IPv4 forms and IPv6 literals that canonicalise to IPv4.
 * Non-loopback http is refused (RFC 8252).
 *
 * @api
 */
final class RedirectUriGuard
{
    private const int MAX_PORT = 65535;

    public function __construct(
        private readonly BlockedHostCatalog $blockedHosts = new BlockedHostCatalog,
    ) {}

    public function isAcceptableForRegistration(string $redirectUri): bool
    {
        try {
            $parsed = $this->parseCanonical($redirectUri);
        } catch (InvalidArgumentException) {
            return false;
        }

        return $this->isSchemeAllowedForParsed($parsed);
    }

    /**
     * Applies the same domain policy to DCR and CIMD. The registration keeps
     * the original URI for exact redirect matching at authorization.
     *
     * @param  list<string>  $allowedDomains
     */
    public function isAllowedForRegistration(string $redirectUri, array $allowedDomains): bool
    {
        if (! $this->isAcceptableForRegistration($redirectUri)) {
            return false;
        }

        $redirect = $this->parseCanonical($redirectUri);

        if ($redirect->normalizedHost !== null && $this->isHostBlocked($redirect->normalizedHost)) {
            return false;
        }

        if (! $this->isHttpFamilyScheme($redirect->scheme)) {
            return true;
        }

        if (self::hasEncodedDotSegment($redirect->path)) {
            return false;
        }

        if (in_array('*', $allowedDomains, true)) {
            return true;
        }

        $redirectPath = UriString::removeDotSegments($redirect->path);

        foreach ($allowedDomains as $domain) {
            try {
                $allowed = $this->parseCanonical($domain);
            } catch (InvalidArgumentException) {
                continue;
            }

            if ($allowed->query !== null || self::hasEncodedDotSegment($allowed->path)) {
                continue;
            }

            $allowedPath = UriString::removeDotSegments($allowed->path);

            if ($this->isLoopbackRedirectUri($redirectUri) && $this->isHttpFamilyScheme($allowed->scheme)
                && $allowed->port === null && trim($allowedPath, '/') === ''
                && in_array($allowed->normalizedHost, $this->loopbackHosts(), true)) {
                return true;
            }

            if ($redirect->scheme === $allowed->scheme && $redirect->normalizedHost === $allowed->normalizedHost
                && $redirect->port === $allowed->port && str_starts_with($redirectPath, rtrim($allowedPath, '/').'/')) {
                return true;
            }
        }

        return false;
    }

    /** Browsers and callback servers may interpret separators after decoding a path segment. */
    private static function hasEncodedDotSegment(string $path): bool
    {
        return array_any(explode('/', $path), static function (string $segment): bool {
            if (! str_contains($segment, '%')) {
                return false;
            }

            $parts = explode('/', str_replace('\\', '/', rawurldecode($segment)));

            return array_intersect($parts, ['.', '..']) !== [];
        });
    }

    /**
     * @throws InvalidArgumentException
     */
    public function normalizeHost(string $host): string
    {
        $normalizedHost = Str::lower(rtrim(trim($this->unwrapIpv6Host($host)), '.'));

        if ($normalizedHost === '') {
            throw new InvalidArgumentException('Host is empty.');
        }

        $canonicalIp = $this->canonicalizeIpHostOrRejectAmbiguous($normalizedHost);

        if ($canonicalIp !== null) {
            return $canonicalIp;
        }

        // IDNA_DEFAULT already includes NONTRANSITIONAL_TO_ASCII; OR STD3 so underscores fail.
        $asciiHost = idn_to_ascii(
            $normalizedHost,
            IDNA_DEFAULT | IDNA_USE_STD3_RULES,
            INTL_IDNA_VARIANT_UTS46,
        );

        // idn_to_ascii returns false on STD3/IDNA failure (an input that maps
        // to nothing included); '?' is the legacy soft failure.
        if ($asciiHost === false || str_contains($asciiHost, '?')) {
            throw new InvalidArgumentException('Host is not a valid internationalised domain name.');
        }

        return Str::lower($asciiHost);
    }

    /**
     * @throws InvalidArgumentException
     */
    public function hostOf(string $redirectUri): ?string
    {
        return $this->parseCanonical($redirectUri)->normalizedHost;
    }

    /**
     * RFC 8252 §§7.3 and 8.4 allow a native client to choose its HTTP loopback
     * port at authorization. Compare everything else as registered, including
     * the literal host, path and query. Code exchange also checks the URI
     * bound to the code, including its port, under RFC 6749 §4.1.3.
     *
     * @internal
     *
     * @param  array<mixed>  $registeredRedirectUris
     */
    public function hasRegisteredRedirectUri(array $registeredRedirectUris, string $redirectUri): bool
    {
        if (in_array($redirectUri, $registeredRedirectUris, true)) {
            return true;
        }

        $loopbackUri = $this->withoutLoopbackPort($redirectUri);

        if ($loopbackUri === null) {
            return false;
        }

        foreach ($registeredRedirectUris as $registeredUri) {
            if (is_string($registeredUri) && $loopbackUri === $this->withoutLoopbackPort($registeredUri)) {
                return true;
            }
        }

        return false;
    }

    /** Drop only the decimal port from the original authority without normalizing the URI. */
    private function withoutLoopbackPort(string $redirectUri): ?string
    {
        if (preg_match('~\A(http://(?:localhost|127\.0\.0\.1|\[::1\]))(?::([0-9]+))?(?=[/?]|\z)~i', $redirectUri, $matches) !== 1) {
            return null;
        }

        if (isset($matches[2]) && (int) $matches[2] > self::MAX_PORT) {
            return null;
        }

        return $matches[1].substr($redirectUri, strlen($matches[0]));
    }

    public function displayHostOf(string $redirectUri): string
    {
        try {
            $parsed = $this->parseCanonical($redirectUri);
        } catch (InvalidArgumentException) {
            return '';
        }

        if (! $this->isHttpFamilyScheme($parsed->scheme)) {
            return $parsed->scheme;
        }

        if ($parsed->normalizedHost === null) {
            throw new LogicException('parseCanonical() returned an http(s) URI without a host.');
        }

        return $parsed->normalizedHost;
    }

    /**
     * A guard over the blocked hosts as they are now, for a sweep that checks
     * many clients: outside `/mcp` every check reads the blocklist again.
     *
     * @internal
     */
    public function withLoadedBlockedHosts(): self
    {
        return new self(new BlockedHostCatalog($this->blockedHosts->all($this->normalizeHost(...))));
    }

    public function isHostBlocked(string $host): bool
    {
        try {
            $normalizedHost = $this->normalizeHost($host);
        } catch (InvalidArgumentException) {
            return true;
        }

        foreach ($this->blockedHosts->all($this->normalizeHost(...)) as $blockedHost) {
            if ($normalizedHost === $blockedHost->host) {
                return true;
            }

            if ($blockedHost->shouldMatchSubdomains && str_ends_with($normalizedHost, '.'.$blockedHost->host)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Whether a block of this normalised host needs a second look: loopback,
     * where native MCP clients redirect, a bare top-level domain with its
     * subdomains, or the server's own host.
     *
     * shortcut: a multi-label public suffix such as `co.uk` is not recognised, add a public suffix list if admins block those.
     *
     * @internal
     */
    public function isBroadHostBlock(string $normalizedHost, bool $isSubdomainMatched, string $ownHost): bool
    {
        if (in_array($normalizedHost, $this->loopbackHosts(), true) || $normalizedHost === $ownHost) {
            return true;
        }

        return $isSubdomainMatched
            && (strpbrk($normalizedHost, '.:') === false || str_ends_with($ownHost, '.'.$normalizedHost));
    }

    /**
     * A redirect a native app receives: loopback http or a private-use scheme
     * (RFC 8252 §7.1, §7.3). DCR infers `application_type` from it when the
     * client sends none (OIDC Registration defaults to `web`, which would
     * mislabel every desktop MCP client). An unparseable URI is not native.
     */
    public function isNativeRedirectUri(string $redirectUri): bool
    {
        try {
            $parsed = $this->parseCanonical($redirectUri);
        } catch (InvalidArgumentException) {
            return false;
        }

        if ($parsed->scheme === 'https') {
            return false;
        }

        return $parsed->scheme !== 'http' || in_array($parsed->normalizedHost, $this->loopbackHosts(), true);
    }

    /**
     * Loopback http (RFC 8252 §7.3): the code reaches whatever listens on
     * that port of the user's machine, so a client registered with only such
     * redirects gets a warning on the consent page. An unparseable URI
     * is not loopback.
     */
    public function isLoopbackRedirectUri(string $redirectUri): bool
    {
        try {
            $parsed = $this->parseCanonical($redirectUri);
        } catch (InvalidArgumentException) {
            return false;
        }

        return $parsed->scheme === 'http' && in_array($parsed->normalizedHost, $this->loopbackHosts(), true);
    }

    public function clientHasBlockedRedirectHost(Client $client): bool
    {
        /** @var array<mixed> $redirectUris Passport's redirectUris accessor always returns an array */
        $redirectUris = $client->getAttribute('redirect_uris');

        return $this->hasBlockedRedirectHost($redirectUris);
    }

    /**
     * The same host policy covers the URL that identifies a CIMD client and its callbacks.
     *
     * @internal
     */
    public function clientHasBlockedHost(Client $client, ?string $metadataDocumentUrl): bool
    {
        if ($this->clientHasBlockedRedirectHost($client)) {
            return true;
        }

        $metadataHost = $metadataDocumentUrl === null ? null : $this->parseClientIdentifierUrl($metadataDocumentUrl)?->normalizedHost;

        return $metadataHost !== null && $this->isHostBlocked($metadataHost);
    }

    /**
     * @internal
     *
     * @param  array<mixed>  $redirectUris
     */
    public function hasBlockedRedirectHost(array $redirectUris): bool
    {
        foreach ($redirectUris as $redirectUri) {
            if (! is_string($redirectUri)) {
                continue;
            }

            // Existing rows must still satisfy registration rules (e.g. backslash /
            // hostless forms, non-loopback http); passing them means the parse succeeded.
            if (! $this->isAcceptableForRegistration($redirectUri)) {
                return true;
            }

            $host = $this->hostOf($redirectUri);

            if ($host !== null && $this->isHostBlocked($host)) {
                return true;
            }
        }

        return false;
    }

    /**
     * A CIMD identifier has an HTTPS host and an absolute path with no query
     * or dot segments. This only checks syntax, so it is safe during boot.
     *
     * @internal
     */
    public function parseClientIdentifierUrl(string $url): ?ParsedRedirectUriData
    {
        if (strlen($url) > 2048 || trim($url) !== $url || str_contains($url, '?')) {
            return null;
        }

        try {
            $parsed = $this->parseCanonical($url);
        } catch (InvalidArgumentException) {
            return null;
        }

        foreach (explode('/', $parsed->path) as $segment) {
            if (in_array(rawurldecode($segment), ['.', '..'], true)) {
                return null;
            }
        }

        return $parsed->scheme === 'https' && $parsed->path !== '' && $parsed->path !== '/'
            ? $parsed
            : null;
    }

    /**
     * Single parse for every guard check, shared with ClientMetadataUriGuard.
     * Refuses fragment, backslash, userinfo, hostless http(s), percent-encoded
     * hosts, non-ASCII hosts, non-dotted-decimal IPv4 forms and bracketed
     * literals that canonicalise to IPv4. Raw spaces and invisible formatting,
     * invalid port numbers and ambiguous trailing dots are refused here as well.
     *
     * Parsing only, not validation: it does not apply the scheme allow-list
     * (dangerous schemes pass), the loopback-only rule for http, the
     * unspecified-address rule or the blocklist. Use
     * {@see isAcceptableForRegistration()} and {@see isHostBlocked()} to
     * decide whether a URI is allowed.
     *
     * @internal public only so ClientMetadataUriGuard shares the same parse
     *
     * @throws InvalidArgumentException
     */
    public function parseCanonical(string $redirectUri): ParsedRedirectUriData
    {
        // Check the raw URI before parsing so invisible characters cannot affect its display.
        // Explicit default-ignorable ranges work before PCRE2 10.40. A match error refuses malformed UTF-8.
        if (preg_match(
            '/[\p{Cc}\p{Cf}\p{Z}\x{2800}]
            |[\x{00AD}\x{034F}\x{061C}\x{115F}-\x{1160}\x{17B4}-\x{17B5}\x{180B}-\x{180F}]
            |[\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2060}-\x{206F}\x{3164}\x{FE00}-\x{FE0F}\x{FEFF}\x{FFA0}]
            |[\x{FFF0}-\x{FFF8}\x{1BCA0}-\x{1BCA3}\x{1D173}-\x{1D17A}\x{E0000}-\x{E0FFF}]/ux',
            $redirectUri,
        ) !== 0) {
            throw new InvalidArgumentException('URI contains raw spaces, control or invisible formatting characters, or invalid UTF-8.');
        }

        if (str_contains($redirectUri, '#')) {
            throw new InvalidArgumentException('Redirect URI must not contain a fragment.');
        }

        if (str_contains($redirectUri, '\\')) {
            throw new InvalidArgumentException('Redirect URI must not contain a backslash.');
        }

        try {
            $parts = UriString::parse($redirectUri);
        } catch (Throwable $exception) {
            throw new InvalidArgumentException('Redirect URI could not be parsed.', previous: $exception);
        }

        // League always returns every component key; an absent one is null.
        $scheme = $parts['scheme'];

        if ($scheme === null) {
            throw new InvalidArgumentException('Redirect URI requires a scheme.');
        }

        $normalizedScheme = Str::lower($scheme);

        if ($parts['user'] !== null || $parts['pass'] !== null) {
            throw new InvalidArgumentException('Redirect URI must not contain userinfo.');
        }

        $rawHost = $parts['host'];
        $hasHost = $rawHost !== null && $rawHost !== '';

        if ($this->isHttpFamilyScheme($normalizedScheme) && ! $hasHost) {
            throw new InvalidArgumentException('http(s) redirect URI requires a non-empty host.');
        }

        $port = $parts['port'];

        // League parses the port as an integer, so check the spelling in the original authority.
        if ($port !== null && ($port > self::MAX_PORT || preg_match('~\A[^:]+://[^/?]*:[1-9][0-9]*(?=[/?]|\z)~', $redirectUri) !== 1)) {
            throw new InvalidArgumentException('URI port must be between 1 and 65535 with no leading zeroes.');
        }

        $path = $parts['path'];
        // `cb?` and `cb` are the same redirect: an empty query is no query.
        $query = $parts['query'] === '' ? null : $parts['query'];

        if (! $hasHost) {
            return new ParsedRedirectUriData($normalizedScheme, null, $port, $path, $query);
        }

        if (str_contains($rawHost, '%')) {
            throw new InvalidArgumentException('Redirect host must not be percent-encoded.');
        }

        $this->assertRedirectHostIsAscii($rawHost);

        $normalizedHost = $this->normalizeHost($rawHost);

        // A DNS name may have one root dot. Loopback uses the literal host spelling.
        if (str_ends_with($rawHost, '.')
            && (str_ends_with($rawHost, '..') || in_array($normalizedHost, $this->loopbackHosts(), true))) {
            throw new InvalidArgumentException('URI host has an invalid trailing dot.');
        }

        $isIpv6Literal = str_starts_with($rawHost, '[');

        // A browser uses the literal IPv6 destination. Folding serves host blocks only.
        if ($isIpv6Literal && filter_var($normalizedHost, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            throw new InvalidArgumentException('Redirect host must use a direct IPv4 or IPv6 address.');
        }

        return new ParsedRedirectUriData(
            $normalizedScheme,
            $normalizedHost,
            $port,
            $path,
            $query,
            isIpv6Literal: $isIpv6Literal,
        );
    }

    private function isSchemeAllowedForParsed(ParsedRedirectUriData $parsed): bool
    {
        if (in_array($parsed->scheme, $this->dangerousSchemes(), true)) {
            return false;
        }

        // 0.0.0.0 and :: reach services on the user's own machine on Linux and
        // macOS, so they are never a valid destination for any scheme.
        if (in_array($parsed->normalizedHost, ['0.0.0.0', '::'], true)) {
            return false;
        }

        if ($this->isHttpFamilyScheme($parsed->scheme)) {
            // parseCanonical never yields a null http(s) host (throws instead).
            if ($parsed->scheme === 'https') {
                return true;
            }

            return in_array($parsed->normalizedHost, $this->loopbackHosts(), true);
        }

        $customSchemes = config('mcp.custom_schemes', []);

        if (! is_array($customSchemes)) {
            return false;
        }

        $allowed = [];

        foreach ($customSchemes as $value) {
            if (is_string($value)) {
                $allowed[] = Str::lower($value);
            }
        }

        return in_array($parsed->scheme, $allowed, true);
    }

    /**
     * Canonical IPv4/IPv6, or null when the host is not an IP. Throws on forms
     * WHATWG URL parsing would treat as non-dotted-decimal IPv4.
     *
     * @throws InvalidArgumentException
     */
    private function canonicalizeIpHostOrRejectAmbiguous(string $host): ?string
    {
        if (str_contains($host, '%') || str_contains($host, "\0")) {
            throw new InvalidArgumentException('Host contains a forbidden character.');
        }

        if ($this->hasLeadingZeroIpv4Octet($host)) {
            throw new InvalidArgumentException('Leading-zero IPv4 octets are not allowed.');
        }

        if ($this->isForbiddenIpv4Notation($host)) {
            throw new InvalidArgumentException('Non-canonical IPv4 host forms are not allowed.');
        }

        try {
            $packed = inet_pton($host);
        } catch (\ValueError) {
            throw new InvalidArgumentException('Host is not a valid IP address.');
        }

        if ($packed === false) {
            return null;
        }

        if (strlen($packed) === 16) {
            $embeddedIpv4 = $this->embeddedIpv4FromMappedOrTranslated($packed);

            if ($embeddedIpv4 !== null) {
                return $embeddedIpv4;
            }

            // inet_ntop writes IPv6 in lower case.
            return $this->formatPackedIp($packed);
        }

        // The only other inet_pton result is four IPv4 bytes.
        $canonical = $this->formatPackedIp($packed);

        // inet_pton accepts octal/ambiguous spellings; only dotted-decimal may proceed.
        if ($host !== $canonical) {
            throw new InvalidArgumentException('Non-canonical IPv4 host forms are not allowed.');
        }

        return $canonical;
    }

    /**
     * inet_ntop fails only on a length other than 4 or 16 bytes, which
     * inet_pton never produces.
     */
    private function formatPackedIp(string $packedAddress): string
    {
        $formattedAddress = inet_ntop($packedAddress);

        if ($formattedAddress === false) {
            throw new LogicException('formatPackedIp() was given a packed address of the wrong length.');
        }

        return $formattedAddress;
    }

    /**
     * Integer, hex, short, octal and other spellings WHATWG URL parsing would
     * read as IPv4. WHATWG treats a host whose last label is numeric as an
     * IPv4 address, so such a host is allowed only as four decimal octets of
     * 0..255; anything else (`127.1`, `2130706433`, `0177.0.0.1`,
     * `256.0.0.1`, `example.123`) is refused here instead of being left to
     * inet_pton, whose answer differs between glibc and macOS.
     */
    private function isForbiddenIpv4Notation(string $host): bool
    {
        // IPv6 literals (possibly ending in an embedded dotted quad) go to inet_pton.
        if (str_contains($host, ':')) {
            return false;
        }

        // afterLast returns the whole string when '.' is absent — no ternary.
        $lastLabel = Str::afterLast($host, '.');

        // Hex IPv4 as a host or last label only (keep 0xproject.io usable).
        if (preg_match('/^0x[0-9a-f]+$/i', $lastLabel) === 1) {
            return true;
        }

        if (preg_match('/^\d+$/', $lastLabel) !== 1) {
            return false;
        }

        $decimalOctet = '(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)';

        return preg_match('/^'.$decimalOctet.'(?:\.'.$decimalOctet.'){3}$/', $host) !== 1;
    }

    /**
     * Octal-looking dotted-decimal octets. Checked before inet_pton so glibc
     * vs macOS inet_pton differences cannot hide the refusal.
     */
    private function hasLeadingZeroIpv4Octet(string $host): bool
    {
        if (preg_match('/^(?:\d{1,3}\.){3}\d{1,3}$/', $host) !== 1) {
            return false;
        }

        foreach (explode('.', $host) as $octet) {
            if (strlen($octet) > 1 && str_starts_with($octet, '0')) {
                return true;
            }
        }

        return false;
    }

    /**
     * Embedded IPv4 from ::ffff:/96, ::ffff:0:0/96, ::/96 (except ::/127),
     * 64:ff9b::/96 or 64:ff9b:1::/48 — same rules as ClientThrottleKey.
     */
    private function embeddedIpv4FromMappedOrTranslated(string $packed): ?string
    {
        $isIpv4Mapped = str_starts_with($packed, "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff");
        $isIpv4Translated = str_starts_with($packed, "\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\x00\x00");
        $isIpv4Compatible = str_starts_with($packed, "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00");
        $isNat64WellKnown = str_starts_with($packed, "\x00\x64\xff\x9b\x00\x00\x00\x00\x00\x00\x00\x00");
        // 64:ff9b:1::/48 — prefix bytes 0..5 then six zero bytes; tested via [64:ff9b:1::a.b.c.d].
        $isNat64Local = str_starts_with($packed, "\x00\x64\xff\x9b\x00\x01")
            && substr($packed, 6, 6) === "\x00\x00\x00\x00\x00\x00";

        if ($isIpv4Compatible && substr($packed, 0, 15) === str_repeat("\x00", 15)) {
            return null;
        }

        if (! $isIpv4Mapped && ! $isIpv4Translated && ! $isIpv4Compatible && ! $isNat64WellKnown && ! $isNat64Local) {
            return null;
        }

        return $this->formatPackedIp(substr($packed, 12));
    }

    private function isHttpFamilyScheme(string $normalizedScheme): bool
    {
        return $normalizedScheme === 'http' || $normalizedScheme === 'https';
    }

    /**
     * @throws InvalidArgumentException
     */
    private function assertRedirectHostIsAscii(string $host): void
    {
        $candidate = $this->unwrapIpv6Host($host);

        if (preg_match('/[^\x00-\x7F]/', $candidate) === 1) {
            throw new InvalidArgumentException('Redirect host must be ASCII; register the punycode form for an IDN.');
        }
    }

    private function unwrapIpv6Host(string $host): string
    {
        if (str_starts_with($host, '[') && str_ends_with($host, ']')) {
            return substr($host, 1, -1);
        }

        return $host;
    }

    /**
     * @return list<string>
     */
    private function dangerousSchemes(): array
    {
        return [
            'javascript',
            'data',
            'vbscript',
            'file',
        ];
    }

    /**
     * @return list<string>
     */
    private function loopbackHosts(): array
    {
        return [
            '127.0.0.1',
            'localhost',
            '::1',
        ];
    }
}
