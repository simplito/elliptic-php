<?php
require_once __DIR__ . "/../vendor/autoload.php";

class ECDHValidationTest extends \PHPUnit\Framework\TestCase {
    public function shortCurveNames() {
        return [ ['secp256k1'], ['p256'], ['p384'] ];
    }

    /**
     * @dataProvider shortCurveNames
     */
    public function test_derive_should_reject_public_key_not_on_curve($name) {
        $ecdh = new \Elliptic\EC($name);
        $s1 = $ecdh->genKeyPair();
        $s2 = $ecdh->genKeyPair();

        // Uncompressed encoding with the last byte of y changed: not on the curve
        $pub = $s2->getPublic(false, 'hex');
        $last = hexdec(substr($pub, -2));
        $bad = substr($pub, 0, -2) . sprintf('%02x', $last ^ 1);
        $badKey = $ecdh->keyFromPublic($bad, 'hex');
        $this->assertFalse($badKey->validate()["result"]);

        $this->expectException(\Exception::class);
        $s1->derive($badKey->getPublic());
    }

    /**
     * @dataProvider shortCurveNames
     */
    public function test_derive_should_reject_xy_public_key_not_on_curve($name) {
        $ecdh = new \Elliptic\EC($name);
        $s1 = $ecdh->genKeyPair();
        $badKey = $ecdh->keyFromPublic([ "x" => "01", "y" => "01" ]);

        $this->expectException(\Exception::class);
        $s1->derive($badKey->getPublic());
    }

    public function test_curve25519_public_key_should_validate() {
        $ecdh = new \Elliptic\EC('curve25519');
        $key = $ecdh->genKeyPair();
        $this->assertTrue($key->getPublic()->validate());
        $this->assertTrue($key->validate()["result"]);
    }
}
