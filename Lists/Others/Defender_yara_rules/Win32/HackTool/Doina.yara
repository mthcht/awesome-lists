rule HackTool_Win32_Doina_2147985768_0
{
    meta:
        author = "defender2yara"
        detection_name = "HackTool:Win32/Doina!atmn"
        threat_id = "2147985768"
        type = "HackTool"
        platform = "Win32: Windows 32-bit platform"
        family = "Doina"
        severity = "High"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "15"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "protokol-v1-nk-conf" ascii //weight: 3
        $x_3_2 = "/protokol-client.installed" ascii //weight: 3
        $x_3_3 = "PK_PERSIST_ROOT" ascii //weight: 3
        $x_3_4 = "payload exits early" ascii //weight: 3
        $x_3_5 = "protokol service" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

