<?php

declare(strict_types=1);

namespace Qiick\McpOAuth\Contracts;

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;
use Qiick\McpOAuth\Data\ClientInfoData;
use Qiick\McpOAuth\Data\ConsentDecisionData;
use Qiick\McpOAuth\Data\ConsentOptionsData;

/**
 * What the consent screen offers, and whether an approval stays within it.
 *
 * @api
 */
interface ConsentProviderContract
{
    /**
     * Describe the product scope levels and the user's current grantability.
     * Include supported but ungrantable levels so the page can explain them.
     * On approval or preview, the client carries the recognized scope ceiling
     * captured from this vocabulary when consent was rendered.
     */
    public function options(Request $request, Authenticatable $user, ClientInfoData $client): ConsentOptionsData;

    /**
     * Throws when the posted choices leave the offered set or the user may not
     * approve at all (422 field errors, or 403). Consent preview also uses
     * this check, so validation must have no side effects.
     */
    public function validate(Request $request, Authenticatable $user, ConsentDecisionData $decision): void;
}
