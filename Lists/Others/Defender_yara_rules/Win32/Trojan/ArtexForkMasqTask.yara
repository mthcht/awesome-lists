rule Trojan_Win32_ArtexForkMasqTask_A_2147985631_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/ArtexForkMasqTask.A"
        threat_id = "2147985631"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "ArtexForkMasqTask"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "schtasks" wide //weight: 1
        $x_1_2 = "/create" wide //weight: 1
        $x_1_3 = "\\microsoft\\windows\\" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

