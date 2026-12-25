rule Ransom_Win64_Malgent_2147985336_0
{
    meta:
        author = "defender2yara"
        detection_name = "Ransom:Win64/Malgent!atmn"
        threat_id = "2147985336"
        type = "Ransom"
        platform = "Win64: Windows 64-bit platform"
        family = "Malgent"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "12"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "ALL YOUR FILES ARE ENCRYPTED" ascii //weight: 3
        $x_3_2 = "with AES-256-GCM. Each file carries its own key; every key is locked" ascii //weight: 3
        $x_3_3 = "backup catalog and the recovery environment were removed before the" ascii //weight: 3
        $x_3_4 = "Third-party \"decryptors\" will destroy your data and empty your" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

