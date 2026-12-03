<?php
require_once __DIR__ . "/../vendor/autoload.php";

use \Elliptic\EC;
use \BN\BN;

class ECDSAMessageTest extends \PHPUnit\Framework\TestCase {
    const PRIV = "1f2e3d4c5b6a79881f2e3d4c5b6a79881f2e3d4c5b6a79881f2e3d4c5b6a7988";

    // SHA-512 digest (64 bytes) on a 256-bit curve: only the leftmost 256 bits count
    public function test_long_hash_with_leading_zero_byte_should_use_leftmost_bits() {
        $ec = new EC("p256");
        $key = $ec->keyFromPrivate(self::PRIV);

        // A 64-byte digest that starts with 00, and its leftmost 32 bytes
        $digest = "00" . str_repeat("a5", 63);
        $leftmost = substr($digest, 0, 64);

        $sig = $key->sign($digest);
        $this->assertTrue($key->verify($leftmost, $sig));
        $this->assertTrue($key->verify($digest, $key->sign($leftmost)));

        // Same as a byte array
        $this->assertTrue($key->verify(\Elliptic\Utils::toArray($digest, "hex"), $sig));
    }

    public function test_long_hash_without_leading_zero_should_use_leftmost_bits() {
        $ec = new EC("p256");
        $key = $ec->keyFromPrivate(self::PRIV);
        $digest = "5a" . str_repeat("a5", 63);
        $this->assertTrue($key->verify(substr($digest, 0, 64), $key->sign($digest)));
    }

    // RFC 6979 bits2int: for P-521 the 66-byte candidate k is shifted right
    // by 7 bits, also when its first byte is 00
    public function test_p521_nonce_candidate_with_leading_zero_byte_should_be_truncated() {
        $ec = new EC("p521");
        $key = $ec->keyFromPrivate("01" . str_repeat("5a", 65));
        $hash = hash("sha512", "nonce");

        // Find a message whose first nonce candidate starts with 00 by
        // replaying the HMAC-DRBG the way sign() seeds it
        $bytes = $ec->n->byteLength();
        for ($i = 0; ; $i++) {
            $hash = hash("sha512", "nonce " . $i);
            $msg = (new BN($hash, 16))->ushrn(0);
            $drbg = new \Elliptic\HmacDRBG(array(
                "hash" => $ec->hash,
                "entropy" => $key->getPrivate()->toArray("be", $bytes),
                "nonce" => $msg->toArray("be", $bytes),
                "pers" => "",
                "persEnc" => false
            ));
            $candidate = $drbg->generate($bytes);
            if ($candidate[0] === 0)
                break;
        }
        $expectedK = (new BN($candidate))->ushrn(7);
        $expectedR = $ec->g->mul($expectedK)->getX()->umod($ec->n);

        $sig = $key->sign($hash);
        $this->assertEquals($expectedR->toString(16), $sig->r->toString(16));
        $this->assertTrue($key->verify($hash, $sig));
    }

    public function test_sign_should_reject_negative_message() {
        $ec = new EC("secp256k1");
        $key = $ec->keyFromPrivate(self::PRIV);
        $this->expectException(\Exception::class);
        $key->sign("-" . hash("sha256", "negative"));
    }

    public function test_verify_should_reject_negative_message() {
        $ec = new EC("secp256k1");
        $key = $ec->keyFromPrivate(self::PRIV);
        $hash = hash("sha256", "negative");
        $sig = $key->sign($hash);
        $this->assertTrue($key->verify($hash, $sig));
        $this->assertFalse($key->verify("-" . $hash, $sig));
    }

    // BN accepts a "0x" prefix, it is not a part of the message
    public function test_hex_prefix_should_not_change_signature() {
        foreach (["secp256k1", "p256"] as $name) {
            $ec = new EC($name);
            $key = $ec->keyFromPrivate(self::PRIV);
            $hash = hash("sha256", "prefix");
            $this->assertEquals($key->sign($hash)->toDER("hex"), $key->sign("0x" . $hash)->toDER("hex"));
            $this->assertTrue($key->verify($hash, $key->sign("0x" . $hash)));
            $this->assertTrue($key->verify("0x" . $hash, $key->sign($hash)));
        }
    }

    public function test_hex_prefix_should_not_change_signature_of_long_hash() {
        $ec = new EC("p256");
        $key = $ec->keyFromPrivate(self::PRIV);
        $digest = "00" . str_repeat("a5", 63);
        $this->assertEquals($key->sign($digest)->toDER("hex"), $key->sign("0x" . $digest)->toDER("hex"));
        $this->assertTrue($key->verify(substr($digest, 0, 64), $key->sign("0x" . $digest)));
    }
}
