<?php

declare(strict_types=1);

dataset('redirect hosts with embedded IPv4', [
    'IPv4-mapped' => '[::ffff:127.0.0.1]',
    'IPv4-translated' => '[::ffff:0:7f00:1]',
    'IPv4-compatible' => '[::7f00:1]',
    'NAT64 well-known prefix' => '[64:ff9b::7f00:1]',
    'NAT64 local-use prefix' => '[64:ff9b:1::7f00:1]',
]);
