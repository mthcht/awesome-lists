rule HackTool_Win32_PrintSpoof_2147985313_0
{
    meta:
        author = "defender2yara"
        detection_name = "HackTool:Win32/PrintSpoof!atmn"
        threat_id = "2147985313"
        type = "HackTool"
        platform = "Win32: Windows 32-bit platform"
        family = "PrintSpoof"
        severity = "High"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "13"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "q61c.exe" ascii //weight: 3
        $x_3_2 = "q132o.txt 2>&1" wide //weight: 3
        $x_3_3 = "WMI-Create rv=" wide //weight: 3
        $x_2_4 = "ImpersonateNamedPipeClient" ascii //weight: 2
        $x_2_5 = "CreateProcessWithTokenW" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

