rule Backdoor_Win64_Malgent_2147985343_0
{
    meta:
        author = "defender2yara"
        detection_name = "Backdoor:Win64/Malgent!atmn"
        threat_id = "2147985343"
        type = "Backdoor"
        platform = "Win64: Windows 64-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "/reg?id=" wide //weight: 3
        $x_3_2 = "/task?id=" wide //weight: 3
        $x_3_3 = "/r?id=" wide //weight: 3
        $x_1_4 = "cmd.exe" wide //weight: 1
        $x_1_5 = "set_RedirectStandardOutput" ascii //weight: 1
        $x_1_6 = "set_RedirectStandardError" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_3_*) and 2 of ($x_1_*))) or
            ((3 of ($x_3_*))) or
            (all of ($x*))
        )
}

rule Backdoor_Win64_Malgent_2147985343_1
{
    meta:
        author = "defender2yara"
        detection_name = "Backdoor:Win64/Malgent!atmn"
        threat_id = "2147985343"
        type = "Backdoor"
        platform = "Win64: Windows 64-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "hub_cmd_json unwrap_len=%d json_bytes=%u has_psh=%d has_cmd=%d" ascii //weight: 3
        $x_3_2 = "hub_b64_chain pass=%d in_bytes=%u out_bytes=%d" ascii //weight: 3
        $x_3_3 = "hub_cmd_kind=psh b64_len=%d" ascii //weight: 3
        $x_3_4 = "hub_ps1_written bytes=%lu" ascii //weight: 3
        $x_3_5 = "hub_reply idc=%s out_raw=%d out_esc=%d reply_bytes=%u" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (3 of ($x*))
}

