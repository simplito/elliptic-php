<?php
require_once __DIR__ . "/../vendor/autoload.php";

use \Elliptic\EdDSA;
use \BN\BN;

class EdDSAMalleabilityTest extends \PHPUnit\Framework\TestCase {
    const SECRET = "61233ca4590acd61233ca4590acd61233ca4590acd61233ca4590acd61233ca4";
    const MSG = "ab4c3451";

    // Returns [eddsa, key, signature hex (R || S)]
    public function prepare() {
        $ed25519 = new EdDSA("ed25519");
        $key = $ed25519->keyFromSecret(self::SECRET);
        $sig = $key->sign(self::MSG)->toHex();
        return [$ed25519, $key, $sig];
    }

    public function test_valid_signature_should_verify() {
        list($ed25519, $key, $sig) = $this->prepare();
        $this->assertTrue($key->verify(self::MSG, $sig));
        $this->assertTrue($ed25519->verify(self::MSG, $sig, $ed25519->keyFromPublic($key->getPublic("hex"))));
    }

    public function test_s_not_below_group_order_should_be_rejected() {
        list($ed25519, $key, $sig) = $this->prepare();
        $R = substr($sig, 0, 64);
        $S = $ed25519->decodeInt(\Elliptic\Utils::parseBytes(substr($sig, 64)));
        $SplusN = $S->add($ed25519->curve->n);
        $malleated = $R . strtoupper(\Elliptic\Utils::toHex($ed25519->encodeInt($SplusN)));
        $this->assertEquals(128, strlen($malleated));
        $this->assertFalse($key->verify(self::MSG, $malleated));
    }

    public function test_appended_bytes_should_be_rejected() {
        list($ed25519, $key, $sig) = $this->prepare();
        $this->assertFalse($key->verify(self::MSG, $sig . "00"));
        $this->assertFalse($key->verify(self::MSG, $sig . "0000"));
        $bytes = \Elliptic\Utils::parseBytes($sig);
        $bytes[] = 0;
        $this->assertFalse($key->verify(self::MSG, $bytes));
    }

    public function test_truncated_signature_should_be_rejected() {
        list($ed25519, $key, $sig) = $this->prepare();
        $this->assertFalse($key->verify(self::MSG, substr($sig, 0, 126)));
    }
}
