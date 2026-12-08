rule Trojan_Win64_DepressionLoader_AMTB_2147983721_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/DepressionLoader!AMTB"
        threat_id = "2147983721"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "DepressionLoader"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "8"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "FabricGuard" ascii //weight: 2
        $x_2_2 = "DepressionDLC" ascii //weight: 2
        $x_2_3 = "C:\\SkyAntiLeak" ascii //weight: 2
        $x_2_4 = "DepressionDLC-STOP-LICENSED-SOFTWARE-2026" ascii //weight: 2
        $n_100_5 = "Uninst.exe" ascii //weight: -100
        $n_100_6 = "Uninstaller.exe" ascii //weight: -100
        $n_100_7 = "Uninstal.exe" ascii //weight: -100
    condition:
        (filesize < 20MB) and
        (not (any of ($n*))) and
        (all of ($x*))
}

