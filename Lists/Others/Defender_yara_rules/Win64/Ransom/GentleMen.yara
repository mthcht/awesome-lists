rule Ransom_Win64_GentleMen_KP_2147984026_0
{
    meta:
        author = "defender2yara"
        detection_name = "Ransom:Win64/GentleMen.KP!MTB"
        threat_id = "2147984026"
        type = "Ransom"
        platform = "Win64: Windows 64-bit platform"
        family = "GentleMen"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "vssadmin.exe Delete Shadows" ascii //weight: 1
        $x_1_2 = "AllDisableRegistry" ascii //weight: 1
        $x_1_3 = "Encryption start" ascii //weight: 1
        $x_1_4 = "successfEncrypted Files:Total" ascii //weight: 1
        $x_1_5 = "drop_ransom_note" ascii //weight: 1
        $x_1_6 = "network_sharesencrypt_network_kill" ascii //weight: 1
        $x_1_7 = "disable_recovery" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

