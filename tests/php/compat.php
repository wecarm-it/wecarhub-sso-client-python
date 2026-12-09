<?php
/*
 * PHP 라이브러리(wecar/hub-sso-client)와의 호환 확인용 도우미 — tests/test_php_compat.py 가 부른다.
 *   php compat.php <PHP 라이브러리 경로> < 요청(JSON)   → 결과(JSON)
 */
require $argv[1] . '/autoload.php';

use Wecar\HubSso\AccountVerify\AccountVerifyEndpoint;
use Wecar\HubSso\AccountVerify\HubVerifyResult;
use Wecar\HubSso\Cache\ArrayCache;
use Wecar\HubSso\HubSsoClient;
use Wecar\HubSso\Jwt\IdTokenVerifier;

$in = json_decode(stream_get_contents(STDIN), true);
$out = [];

if (isset($in['sign'])) {
    foreach ($in['sign'] as $case) {
        $out['sign'][] = AccountVerifyEndpoint::sign($case['secret'], $case['timestamp'], base64_decode($case['body']));
    }
}

if (isset($in['return_to'])) {
    foreach ($in['return_to'] as $value) {
        $out['return_to'][] = HubSsoClient::safeReturnTo(base64_decode($value)) !== null;
    }
}

if (isset($in['handle'])) {
    foreach ($in['handle'] as $case) {
        $endpoint = new AccountVerifyEndpoint($case['secret'], ['clientId' => $case['client_id'], 'logger' => function () {
        }], new ArrayCache(), function () use ($case) {
            return $case['now'];
        });
        $response = $endpoint->handle(base64_decode($case['body']), $case['headers'], function ($loginId, $password) {
            if ($loginId === 'hong' && $password === 'pw-1') {
                return HubVerifyResult::success('1024', '홍길동', 'hong');
            }
            if ($loginId === 'kim' && $password === 'pw-2') {
                return HubVerifyResult::inactive();
            }
            return HubVerifyResult::invalidCredentials();
        });
        $out['handle'][] = ['status' => $response->getStatus(), 'body' => $response->getBody()];
    }
}

if (isset($in['id_token'])) {
    foreach ($in['id_token'] as $case) {
        try {
            $claims = (new IdTokenVerifier($case['issuer'], $case['client_id'], 60))->verify($case['token'], function () use ($case) {
                return $case['jwks'];
            }, $case['nonce'], $case['now']);
            $out['id_token'][] = true;
        } catch (\Throwable $exception) {
            $out['id_token'][] = false;
        }
    }
}

echo json_encode($out);
