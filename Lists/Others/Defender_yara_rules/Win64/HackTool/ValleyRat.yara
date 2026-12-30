rule HackTool_Win64_ValleyRat_2147985584_0
{
    meta:
        author = "defender2yara"
        detection_name = "HackTool:Win64/ValleyRat!atmn"
        threat_id = "2147985584"
        type = "HackTool"
        platform = "Win64: Windows 64-bit platform"
        family = "ValleyRat"
        severity = "High"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_4_1 = "server_static_public is empty: (re)build with C2_CONFIG_JSON" ascii //weight: 4
        $x_3_2 = "[evade] sandbox indicator hit, dormant" ascii //weight: 3
        $x_3_3 = "struct variant Task::ShellExec with 1 element" ascii //weight: 3
        $x_2_4 = "[+] EtwEventWrite -> ret0" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

