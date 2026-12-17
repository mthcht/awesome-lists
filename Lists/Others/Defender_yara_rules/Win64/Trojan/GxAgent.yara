rule Trojan_Win64_GxAgent_A_2147984544_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/GxAgent.A"
        threat_id = "2147984544"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "GxAgent"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "Low"
    strings:
        $x_25_1 = {ba 7e 66 04 80 48 8b cb ff 15 ?? ?? ?? ?? 45 8b 46 10 49 8b 56 20 48 8b cb ff 15 ?? ?? ?? ?? 41 3b c7 0f 85 ?? ?? ?? ?? ff 15 ?? ?? ?? ?? 44 8b e8 8d 88 cd d8 ff ff 83 f9 01 0f 86 ?? ?? ?? ?? 48 8b cb}  //weight: 25, accuracy: Low
        $x_20_2 = "boot: c2=%s host=%s port=%u" ascii //weight: 20
        $x_20_3 = "[agent] anti-sandbox delay %d s" ascii //weight: 20
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_20_*))) or
            ((1 of ($x_25_*) and 1 of ($x_20_*))) or
            (all of ($x*))
        )
}

