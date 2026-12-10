rule Ransom_Win32_SFile_AF_2147983880_0
{
    meta:
        author = "defender2yara"
        detection_name = "Ransom:Win32/SFile.AF!MTB"
        threat_id = "2147983880"
        type = "Ransom"
        platform = "Win32: Windows 32-bit platform"
        family = "SFile"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "! cynet ransom protection(don't delete)" ascii //weight: 1
        $x_1_2 = "!losttrustencoded.txt" ascii //weight: 1
        $x_1_3 = "!LostTrustEncoded.txt" ascii //weight: 1
        $x_1_4 = "/c vssadmin.exe delete shadows /all /quiet" ascii //weight: 1
        $x_1_5 = "METAENCRYPTING" ascii //weight: 1
        $x_1_6 = "EncryptionStage" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

