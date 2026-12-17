rule HackTool_Win32_Yogi_2147984554_0
{
    meta:
        author = "defender2yara"
        detection_name = "HackTool:Win32/Yogi!atmn"
        threat_id = "2147984554"
        type = "HackTool"
        platform = "Win32: Windows 32-bit platform"
        family = "Yogi"
        severity = "High"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "n0x_core.exe" wide //weight: 3
        $x_2_2 = "extraction_complete=%s" ascii //weight: 2
        $x_2_3 = "tmp_pw.txt" ascii //weight: 2
        $x_2_4 = "%s_cards.txt" ascii //weight: 2
        $x_1_5 = "\"encrypted_key\"" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

