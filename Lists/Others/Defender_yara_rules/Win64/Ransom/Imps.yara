rule Ransom_Win64_Imps_2147984792_0
{
    meta:
        author = "defender2yara"
        detection_name = "Ransom:Win64/Imps!atmn"
        threat_id = "2147984792"
        type = "Ransom"
        platform = "Win64: Windows 64-bit platform"
        family = "Imps"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "Drop_Ransom_Note Error: Provided directory path is NULL or empty." ascii //weight: 3
        $x_3_2 = "!!!!_READ_ME_NOW.txt" ascii //weight: 3
        $x_2_3 = "DO NOT attempt to modify or decrypt your files yourself." ascii //weight: 2
        $x_2_4 = "CryptEncrypt" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

