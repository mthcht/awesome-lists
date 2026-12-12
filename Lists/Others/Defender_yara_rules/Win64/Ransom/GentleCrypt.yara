rule Ransom_Win64_GentleCrypt_PC_2147984071_0
{
    meta:
        author = "defender2yara"
        detection_name = "Ransom:Win64/GentleCrypt.PC!MTB"
        threat_id = "2147984071"
        type = "Ransom"
        platform = "Win64: Windows 64-bit platform"
        family = "GentleCrypt"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "contraconsu" ascii //weight: 1
        $x_1_2 = "Starting lateral movement..." ascii //weight: 1
        $x_1_3 = "HIS WILL BE THE CHEAPEST AND MOST FAIREST YOU WILL PAY" ascii //weight: 1
        $x_4_4 = "FULL Encryption started [2 min delay]. Going background." ascii //weight: 4
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

