<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Enums;

/**
 * Why a grant was revoked. Carried on events and audit only as this string.
 * A minor release may add cases. Consumers should provide a default arm.
 *
 * @api
 */
enum RevocationReasonEnum: string
{
    case User = 'user';
    case Admin = 'admin';
    case Reuse = 'reuse';
    case Reconsent = 'reconsent';
    case Owner = 'owner';
    /** The client revoked its refresh token (RFC 7009). */
    case Client = 'client';

    /** The installation reached its absolute grant age. */
    case Expired = 'expired';

    /** An automatic revocation for a security reason other than reuse. */
    case Security = 'security';

    case SignedOutEverywhere = 'signed_out_everywhere';
    case TwoFactorReset = 'two_factor_reset';
    case TwoFactorDisabled = 'two_factor_disabled';
    case SessionsRevoked = 'sessions_revoked';
    case AdminGrant = 'admin_grant';

    public function isAccountSecurityChange(): bool
    {
        return in_array($this, [self::SignedOutEverywhere, self::TwoFactorReset, self::TwoFactorDisabled, self::SessionsRevoked], true);
    }
}
