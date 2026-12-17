rule Ransom_Win32_RansomGor_YAB_2147984449_0
{
    meta:
        author = "defender2yara"
        detection_name = "Ransom:Win32/RansomGor.YAB!MTB"
        threat_id = "2147984449"
        type = "Ransom"
        platform = "Win32: Windows 32-bit platform"
        family = "RansomGor"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "5"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "Encrypted files" ascii //weight: 1
        $x_1_2 = "Your network has been encrypted" ascii //weight: 1
        $x_1_3 = "vssadmin Delete Shadows /All /Quiet" ascii //weight: 1
        $x_1_4 = "decryptor" ascii //weight: 1
        $x_1_5 = "restore your files" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

