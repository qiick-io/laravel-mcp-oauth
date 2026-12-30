<?php

declare(strict_types=1);

dataset('invalid registration redirect URIs', [
    'bidi override in path' => "https://app.example/call\u{202E}back",
    'zero-width space in query' => "https://app.example/callback?value=a\u{200B}b",
    'nonbreaking space in path' => "https://app.example/call\u{00A0}back",
    'braille blank in query' => "https://app.example/callback?value=a\u{2800}b",
    'repeated root dots on IPv4 loopback' => 'http://127.0.0.1..:8080/cb',
    'zero port' => 'http://127.0.0.1:0/cb',
    'leading-zero port' => 'http://[::1]:08080/cb',
    'out-of-range IPv6 loopback port' => 'http://[::1]:99999/cb',
]);
