rule Backdoor_Win64_Coba_2147985344_0
{
    meta:
        author = "defender2yara"
        detection_name = "Backdoor:Win64/Coba!atmn"
        threat_id = "2147985344"
        type = "Backdoor"
        platform = "Win64: Windows 64-bit platform"
        family = "Coba"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "hub_cmd_json unwrap_len=%d json_bytes=%u has_psh=%d has_cmd=%d" ascii //weight: 3
        $x_3_2 = "hub_b64_chain pass=%d in_bytes=%u out_bytes=%d" ascii //weight: 3
        $x_3_3 = "hub_ps1_written bytes=%lu" ascii //weight: 3
        $x_3_4 = "hub_reply idc=%s out_raw=%d out_esc=%d reply_bytes=%u" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (3 of ($x*))
}

