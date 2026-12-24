rule Trojan_Win32_SuspWebShell_GV_2147985170_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/SuspWebShell.GV!MTB"
        threat_id = "2147985170"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "SuspWebShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = ".b64" wide //weight: 1
        $x_1_2 = "certutil" wide //weight: 1
        $x_1_3 = "-decode -f" wide //weight: 1
        $x_1_4 = ".vbs" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

