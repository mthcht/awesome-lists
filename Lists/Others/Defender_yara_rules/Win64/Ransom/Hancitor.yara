rule Ransom_Win64_Hancitor_AB_2147983968_0
{
    meta:
        author = "defender2yara"
        detection_name = "Ransom:Win64/Hancitor.AB!MTB"
        threat_id = "2147983968"
        type = "Ransom"
        platform = "Win64: Windows 64-bit platform"
        family = "Hancitor"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "vssadmin delete shadows /all /quiet" ascii //weight: 2
        $x_2_2 = "Your files have been encrypted" ascii //weight: 2
        $x_3_3 = "DECRYPT_MY_FILES.hta" ascii //weight: 3
        $x_1_4 = "c2_beacon" ascii //weight: 1
        $x_1_5 = "steal_passwords" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

