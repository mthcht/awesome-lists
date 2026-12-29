rule Trojan_Win32_XorDecodeStub_A_2147985497_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/XorDecodeStub.A"
        threat_id = "2147985497"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "XorDecodeStub"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_10_1 = {bb 94 72 3f 37 be 00 10 40 00 b9 a0 63 00 00 8a 06 30 d8 88 06 c1 cb 08 46 49 75 f3 68 1b 10 40 00 c3}  //weight: 10, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

