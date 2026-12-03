<?php
require_once __DIR__ . "/../vendor/autoload.php";

use \Elliptic\EC;
use \Elliptic\EC\Signature;

class SignatureDERTest extends \PHPUnit\Framework\TestCase {
    const PRIV = "1f2e3d4c5b6a79881f2e3d4c5b6a79881f2e3d4c5b6a79881f2e3d4c5b6a7988";

    static $fixture = null;

    // A secp256k1 signature whose r has the top bit set, so r is
    // encoded as 00 || r (33 bytes) in strict DER
    public static function fixture() {
        if (self::$fixture === null) {
            $ec = new EC("secp256k1");
            $key = $ec->keyFromPrivate(self::PRIV);
            for ($i = 0; ; $i++) {
                $hash = hash("sha256", "message " . $i);
                $sig = $key->sign($hash);
                $r = str_pad($sig->r->toString(16), 64, "0", STR_PAD_LEFT);
                $s = str_pad($sig->s->toString(16), 64, "0", STR_PAD_LEFT);
                if (hexdec($r[0]) >= 8 && hexdec($s[0]) < 8)
                    break;
            }
            self::$fixture = [
                "hash" => $hash,
                "pub" => $key->getPublic(false, "hex"),
                "r" => "00" . $r,
                "s" => $s,
                "der" => $sig->toDER("hex")
            ];
        }
        return self::$fixture;
    }

    public function test_strict_der_should_be_accepted() {
        $f = self::fixture();
        $this->assertEquals("3045" . "0221" . $f["r"] . "0220" . $f["s"], $f["der"]);
        $sig = new Signature($f["der"], "hex");
        $this->assertEquals($f["der"], $sig->toDER("hex"));

        $ec = new EC("secp256k1");
        $this->assertTrue($ec->verify($f["hash"], $f["der"], $f["pub"], "hex"));
    }

    public function nonDER() {
        return [
            ["long form sequence length"],
            ["sequence length with leading 00"],
            ["long form r length"],
            ["long form s length"],
            ["indefinite length"],
            ["extra 00 in front of r"],
            ["extra 00 in front of s"],
            ["negative r (00 pad dropped)"],
            ["empty r"],
            ["r length past the end"],
        ];
    }

    public static function encode($variant) {
        $f = self::fixture();
        $r = $f["r"];
        $s = $f["s"];
        switch ($variant) {
            case "long form sequence length":       return "308145" . "0221" . $r . "0220" . $s;
            case "sequence length with leading 00": return "30820045" . "0221" . $r . "0220" . $s;
            case "long form r length":              return "3046" . "028121" . $r . "0220" . $s;
            case "long form s length":              return "3046" . "0221" . $r . "028120" . $s;
            case "indefinite length":               return "3080" . "0221" . $r . "0220" . $s . "0000";
            case "extra 00 in front of r":          return "3046" . "0222" . "00" . $r . "0220" . $s;
            case "extra 00 in front of s":          return "3046" . "0221" . $r . "0221" . "00" . $s;
            case "negative r (00 pad dropped)":     return "3044" . "0220" . substr($r, 2) . "0220" . $s;
            case "empty r":                         return "3024" . "0200" . "0220" . $s;
            case "r length past the end":           return "3045" . "0250" . $r . "0220" . $s;
        }
        throw new \Exception("unknown variant " . $variant);
    }

    /**
     * @dataProvider nonDER
     */
    public function test_non_der_encoding_should_be_rejected($variant) {
        $hex = self::encode($variant);
        $this->expectException(\Exception::class);
        $this->expectExceptionMessage("Unknown signature format");
        new Signature($hex, "hex");
    }

    /**
     * @dataProvider nonDER
     */
    public function test_verify_should_not_accept_non_der_encoding($variant) {
        $f = self::fixture();
        $ec = new EC("secp256k1");
        try {
            $result = $ec->verify($f["hash"], self::encode($variant), $f["pub"], "hex");
        } catch (\Exception $e) {
            $result = false;
        }
        $this->assertFalse($result);
    }

    public function test_p521_der_roundtrip_with_long_form_length() {
        $ec = new EC("p521");
        $key = $ec->genKeyPair([ "entropy" => range(1, 66) ]);
        $hash = hash("sha512", "long form");
        $der = $key->sign($hash)->toDER("hex");
        $this->assertEquals("3081", substr($der, 0, 4));
        $this->assertTrue($key->verify($hash, $der));
    }

    // 0x81 is the only valid first octet of a one-octet long form length,
    // the other values of its high bits must not be ignored
    public function nonDERLengthOctet() {
        return [ ["91"], ["a1"], ["c1"], ["f1"] ];
    }

    /**
     * @dataProvider nonDERLengthOctet
     */
    public function test_length_octet_with_extra_bits_should_be_rejected($octet) {
        $ec = new EC("p521");
        $key = $ec->genKeyPair([ "entropy" => range(1, 66) ]);
        $hash = hash("sha512", "long form");
        $der = $key->sign($hash)->toDER("hex");
        $this->assertEquals("3081", substr($der, 0, 4));

        $this->expectException(\Exception::class);
        $this->expectExceptionMessage("Unknown signature format");
        new Signature("30" . $octet . substr($der, 4), "hex");
    }
}
