rule Trojan_Win64_LookBacK_MK_2147984657_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/LookBacK.MK!MTB"
        threat_id = "2147984657"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "LookBacK"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "35"
        strings_accuracy = "High"
    strings:
        $x_20_1 = {8a 94 1c 10 01 00 00 8d 8c 24 10 01 00 00 0f b6 c3 0f b6 44 04 10 32 c2 02 f0 0f b6 c6 03 c8 0f b6 01 88 84 1c 10 01 00 00 43 88 11 81 fb 00 06}  //weight: 20, accuracy: High
        $x_15_2 = {0f b6 c6 8d 8c 24 10 01 00 00 03 c8 8a 19 8a c3 02 c6 fe c6 02 f8 0f b6 c7 8a 94 04 10 01 00 00 88 9c 04 10 01 00 00 88 11 0f b6 c2 0f b6 cb 33 c8 8a 84 0c 10 01 00 00 30 04 2e 46 3b f7}  //weight: 15, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

