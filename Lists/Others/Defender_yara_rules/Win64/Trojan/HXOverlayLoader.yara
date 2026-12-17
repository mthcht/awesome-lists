rule Trojan_Win64_HXOverlayLoader_A_2147984545_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/HXOverlayLoader.A"
        threat_id = "2147984545"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "HXOverlayLoader"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "40"
        strings_accuracy = "Low"
    strings:
        $x_35_1 = {42 88 84 04 ?? ?? ?? ?? 02 84 14 ?? ?? ?? ?? 0f b6 c0 0f b6 84 04 ?? ?? ?? ?? 41 30 04 0a 48 83 c1 01 4c 39 d9}  //weight: 35, accuracy: Low
        $x_35_2 = {0f b7 10 89 d1 66 c1 e9 0c 66 83 f9 0a 75 ?? 41 8b 08 81 e2 ff 0f 00 00 48 83 c0 02 48 01 ca 4d 01 54 15 00 4c 39 c8}  //weight: 35, accuracy: Low
        $x_5_3 = "HX01" ascii //weight: 5
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_35_*) and 1 of ($x_5_*))) or
            ((2 of ($x_35_*))) or
            (all of ($x*))
        )
}

