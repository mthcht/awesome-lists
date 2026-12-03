rule TrojanDropper_Win64_PSWStealer_ARAD_2147983365_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDropper:Win64/PSWStealer.ARAD!MTB"
        threat_id = "2147983365"
        type = "TrojanDropper"
        platform = "Win64: Windows 64-bit platform"
        family = "PSWStealer"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_4_1 = {48 8b 94 24 50 14 00 00 48 8b 84 24 a8 14 00 00 48 01 d0 0f b6 10 48 8b 8c 24 b0 14 00 00 48 8b 84 24 a8 14 00 00 48 01 c8 83 f2 ab 88 10 48 83 84 24 a8 14 00 00 01 48 8b 84 24 a8 14 00 00 48 3b 84 24 a8 13 00 00 72 b7}  //weight: 4, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

