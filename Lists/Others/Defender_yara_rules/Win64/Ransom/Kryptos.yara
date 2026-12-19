rule Ransom_Win64_Kryptos_2147984791_0
{
    meta:
        author = "defender2yara"
        detection_name = "Ransom:Win64/Kryptos!atmn"
        threat_id = "2147984791"
        type = "Ransom"
        platform = "Win64: Windows 64-bit platform"
        family = "Kryptos"
        severity = "Critical"
        info = "atmn: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "KRYPTOS_MASTER_KEY" ascii //weight: 3
        $x_3_2 = "[kryptos] master key deleted" ascii //weight: 3
        $x_2_3 = "YOUR NETWORK AND ALL ATTACHED STORAGE DEVICES HAVE BEEN ENCRYPTED." ascii //weight: 2
        $x_2_4 = "ALTERNATIVE ASSISTANCE & PROOF OF DECRYPTION" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

