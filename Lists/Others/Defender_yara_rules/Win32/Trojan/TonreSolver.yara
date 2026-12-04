rule Trojan_Win32_TonreSolver_PA_2147983485_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/TonreSolver.PA!MTB"
        threat_id = "2147983485"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "TonreSolver"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_5_1 = "node.exe" wide //weight: 5
        $x_1_2 = "fetch" wide //weight: 1
        $x_1_3 = "eval" wide //weight: 1
        $x_1_4 = "https://" wide //weight: 1
        $x_1_5 = ".metadata.description" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

