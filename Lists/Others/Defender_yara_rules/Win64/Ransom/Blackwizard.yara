rule Ransom_Win64_Blackwizard_KX_2147983996_0
{
    meta:
        author = "defender2yara"
        detection_name = "Ransom:Win64/Blackwizard.KX!MTB"
        threat_id = "2147983996"
        type = "Ransom"
        platform = "Win64: Windows 64-bit platform"
        family = "Blackwizard"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "Low"
    strings:
        $x_2_1 = {89 d0 f6 e1 66 05 35 7e 66 41 33 04 ?? 66 41 89 04 50 48 83 c2 01 48 83 fa 0c}  //weight: 2, accuracy: Low
        $x_1_2 = "SeDebugPrivilege" ascii //weight: 1
        $x_2_3 = "OutputDebugStringA" ascii //weight: 2
        $x_1_4 = "BCryptDecrypt" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

