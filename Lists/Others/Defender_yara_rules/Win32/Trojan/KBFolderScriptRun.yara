rule Trojan_Win32_KBFolderScriptRun_A_2147984813_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/KBFolderScriptRun.A"
        threat_id = "2147984813"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "KBFolderScriptRun"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "3"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "\\appdata\\roaming\\kb" wide //weight: 2
        $x_1_2 = ".js" wide //weight: 1
        $x_1_3 = ".java" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((1 of ($x_2_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

