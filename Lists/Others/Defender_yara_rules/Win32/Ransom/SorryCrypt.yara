rule Ransom_Win32_SorryCrypt_AMTB_2147984491_0
{
    meta:
        author = "defender2yara"
        detection_name = "Ransom:Win32/SorryCrypt!AMTB"
        threat_id = "2147984491"
        type = "Ransom"
        platform = "Win32: Windows 32-bit platform"
        family = "SorryCrypt"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = ".sorry" ascii //weight: 1
        $x_1_2 = "All encryption groups completed." ascii //weight: 1
        $x_1_3 = "README.md" ascii //weight: 1
        $x_1_4 = "stop MSSQLSERVER" ascii //weight: 1
        $x_1_5 = "Global\\WinSingle" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

