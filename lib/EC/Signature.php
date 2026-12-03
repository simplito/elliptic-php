<?php

namespace Elliptic\EC;

use Elliptic\Utils;
use BN\BN;

class Signature
{
    public $r;
    public $s;
    public $recoveryParam;

    function __construct($options, $enc = false)
    {
        if ($options instanceof Signature) {
            $this->r = $options->r;
            $this->s = $options->s;
            $this->recoveryParam = $options->recoveryParam;
            return;
        }
        
        if (isset($options['r'])) {
            assert(isset($options["r"]) && isset($options["s"])); //, "Signature without r or s");
            $this->r = new BN($options["r"], 16);
            $this->s = new BN($options["s"], 16);

            if( isset($options["recoveryParam"]) )
                $this->recoveryParam = $options["recoveryParam"];
            else
                $this->recoveryParam = null;
            return;
        }

        if (!$this->_importDER($options, $enc))
            throw new \Exception('Unknown signature format');

    }

    // Reads a DER length; returns false for anything that is not the
    // shortest (definite) encoding, or that runs past the end of $buf
    private static function getLength($buf, &$pos)
    {
        if( !isset($buf[$pos]) )
            return false;
        $initial = $buf[$pos++];
        if( !($initial & 0x80) )
            return $initial;

        // Low 7 bits only: any other value of the high bits is not DER
        $octetLen = $initial & 0x7f;
        // Indefinite length or overflow
        if( $octetLen === 0 || $octetLen > 4 )
            return false;
        // Leading zero octets
        if( !isset($buf[$pos]) || $buf[$pos] === 0x00 )
            return false;

        $val = 0;
        for($i = 0; $i < $octetLen; $i++)
        {
            if( !isset($buf[$pos]) )
                return false;
            $val = $val << 8;
            $val = $val | $buf[$pos];
            $pos++;
        }
        // Long form used for a length that fits the short form
        if( $val <= 0x7f )
            return false;
        return $val;
    }

    // Reads a DER INTEGER body of $len bytes; returns false unless it is a
    // minimally encoded, non-negative integer
    private static function getInteger($buf, &$pos, $len)
    {
        if( $len === false || $len === 0 || $pos + $len > count($buf) )
            return false;
        $int = array_slice($buf, $pos, $len);
        $pos += $len;

        // Negative number
        if( $int[0] & 0x80 )
            return false;
        // Leading zero byte is only allowed before a byte with the high bit set
        if( $int[0] === 0 )
        {
            if( $len === 1 || !($int[1] & 0x80) )
                return false;
            $int = array_slice($int, 1);
        }
        return $int;
    }

    private static function rmPadding(&$buf)
    {
        $i = 0;
        $len = count($buf) - 1;
        while($i < $len && !$buf[$i] && !($buf[$i+1] & 0x80) )
            $i++;

        if( $i === 0 )
            return $buf;

        return array_slice($buf, $i);
    }

    private function _importDER($data, $enc)
    {
        $data = Utils::toArray($data, $enc);
        $dataLen = count($data);
        $place = 0;

        // Strict DER only: one encoding per signature
        if( $dataLen < 1 || $data[$place++] !== 0x30)
            return false;

        $len = self::getLength($data, $place);
        if( $len === false || ($len + $place) !== $dataLen )
            return false;

        if( !isset($data[$place]) || $data[$place++] !== 0x02 )
            return false;

        $rlen = self::getLength($data, $place);
        $r = self::getInteger($data, $place, $rlen);
        if( $r === false )
            return false;

        if( !isset($data[$place]) || $data[$place++] !== 0x02 )
            return false;

        $slen = self::getLength($data, $place);
        if( $slen === false || $dataLen !== $slen + $place )
            return false;
        $s = self::getInteger($data, $place, $slen);
        if( $s === false )
            return false;

        $this->r = new BN($r);
        $this->s = new BN($s);
        $this->recoveryParam = null;

        return true;
    }

    private static function constructLength(&$arr, $len)
    {
        if( $len < 0x80 )
        {
            array_push($arr, $len);
            return;
        }

        $octets = 1 + (log($len) / M_LN2 >> 3);
        array_push($arr, $octets | 0x80);
        while(--$octets)
            array_push($arr, ($len >> ($octets << 3)) & 0xff);
        array_push($arr, $len);
    }

    public function toDER($enc = false)
    {
        $r = $this->r->toArray();
        $s = $this->s->toArray();

        //Pad values
        if( $r[0] & 0x80 )
            array_unshift($r, 0);
        if( $s[0] & 0x80 )
            array_unshift($s, 0);

        $r = self::rmPadding($r);
        $s = self::rmPadding($s);

        // Drop redundant leading zero bytes, but keep one byte: s == 0 is 00
        while( count($s) > 1 && !$s[0] && !($s[1] & 0x80) )
            $s = array_slice($s, 1);

        $arr = array(0x02);
        self::constructLength($arr, count($r));
        $arr = array_merge($arr, $r, array(0x02));
        self::constructLength($arr, count($s));
        $backHalf = array_merge($arr, $s);
        $res = array(0x30);
        self::constructLength($res, count($backHalf));
        $res = array_merge($res, $backHalf);

        return Utils::encode($res, $enc);
    }
}

?>
