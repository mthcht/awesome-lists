rule Trojan_Win64_SparrowWocky_AY_2147984594_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/SparrowWocky.AY!MTB"
        threat_id = "2147984594"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "SparrowWocky"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "3"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {48 8d 15 e1 ea 03 00 48 8b c8 e8 ?? ?? ?? ?? 48 8d 15 e2 ea 03 00 48 8b cb e8 ?? ?? ?? ?? 4c 8d 45 38 48 39 7d 50 4c 0f 47 45 38 48 8d 15 d6 ea 03 00 48 8b cb e8 ?? ?? ?? ?? 4c 8d 45 18 48 39 7d 30 4c 0f 47 45 18 48 8d 15 ba ea 03 00 48 8b cb e8}  //weight: 2, accuracy: Low
        $x_1_2 = {48 8b fa c7 45 c0 4d 61 63 68 f3 0f 7f 4d e0 c7 45 c4 69 6e 65 47 c7 45 c8 75 69 64 00 c7 45 b8 00 00 00 00 ff 15 ?? ?? ?? ?? 48 8b c8 48 8d 15 15 d2 03 00 ff 15}  //weight: 1, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

