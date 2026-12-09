rule Trojan_Win64_LockScreen_AB_2147983764_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/LockScreen.AB!MTB"
        threat_id = "2147983764"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "LockScreen"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_6_1 = {49 8d 04 0a 48 99 48 8d 49 01 0f b6 d2 48 03 c2 0f b6 c0 48 2b c2 88 41 ff 49 83 e9 01 75 e1 33 ff 89 7c 24 60 44 8b cf 0f 1f 84 00 00 00 00 00 41 0f be 10 4d 8d 40 01 8b 44 24 60 49 ff c1 03 c2 89 44 24 60 49 81 f9 00 10 00 00 7c e2}  //weight: 6, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

