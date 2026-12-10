rule Trojan_Win64_FarfliRat_PA_2147983991_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/FarfliRat.PA!MTB"
        threat_id = "2147983991"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "FarfliRat"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "Low"
    strings:
        $x_1_1 = "SOFTWARE\\RRCfg" ascii //weight: 1
        $x_4_2 = {33 d2 48 8d 0d ?? ?? ?? ?? 0f 1f 80 00 00 00 00 8d 42 ?? 48 ff c2 30 44 0a ?? 48 81 fa ?? ?? ?? ?? 72}  //weight: 4, accuracy: Low
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

