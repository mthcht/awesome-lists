rule Trojan_Win32_CrossRAT_2147983095_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win32/CrossRAT!atmn"
        threat_id = "2147983095"
        type = "Trojan"
        platform = "Win32: Windows 32-bit platform"
        family = "CrossRAT"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "22"
        strings_accuracy = "Low"
    strings:
        $x_10_1 = "schtasks" wide //weight: 10
        $x_10_2 = "/run" wide //weight: 10
        $x_2_3 = {2f 00 74 00 6e 00 20 00 [0-1] 53 00 6f 00 66 00 74 00 50 00 6c 00 75 00 73 00 39 00 30 00}  //weight: 2, accuracy: Low
        $x_2_4 = {2f 00 74 00 6e 00 20 00 [0-1] 57 00 65 00 62 00 57 00 6f 00 72 00 6b 00 65 00 72 00}  //weight: 2, accuracy: Low
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_10_*) and 1 of ($x_2_*))) or
            (all of ($x*))
        )
}

