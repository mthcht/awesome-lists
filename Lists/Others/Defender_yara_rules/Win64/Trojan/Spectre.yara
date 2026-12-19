rule Trojan_Win64_Spectre_2147984788_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Spectre!atmn"
        threat_id = "2147984788"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Spectre"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "v20 dkz loop end got=%d cand=%d valid=%d saw=%d dlls=%d tg=%d why=%c" ascii //weight: 3
        $x_3_2 = "v20 elevator in-process OK" ascii //weight: 3
        $x_2_3 = "v20 live inject OK" ascii //weight: 2
        $x_2_4 = "[INFO] Path : %s_%s_[%s].txt" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

