rule HackTool_Win32_Malgent_2147984555_0
{
    meta:
        author = "defender2yara"
        detection_name = "HackTool:Win32/Malgent!atmn"
        threat_id = "2147984555"
        type = "HackTool"
        platform = "Win32: Windows 32-bit platform"
        family = "Malgent"
        severity = "High"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "abe_agent.dll" ascii //weight: 3
        $x_3_2 = "%s\\n0x_abe.key" ascii //weight: 3
        $x_2_3 = "app_bound_encrypted_key" ascii //weight: 2
        $x_1_4 = "%s\\Google\\Chrome\\User Data\\Local State" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

