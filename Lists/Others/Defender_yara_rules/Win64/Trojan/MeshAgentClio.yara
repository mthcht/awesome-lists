rule Trojan_Win64_MeshAgentClio_A_2147984398_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/MeshAgentClio.A"
        threat_id = "2147984398"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "MeshAgentClio"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "6"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "WinIISSuitesvc" ascii //weight: 1
        $x_1_2 = "cloud.cliomanager.com" ascii //weight: 1
        $x_1_3 = "Windows IIS Business Suite" ascii //weight: 1
        $x_1_4 = "MeshCentralRoot-ff16be1" ascii //weight: 1
        $x_1_5 = "_RemoteDesktopStream" ascii //weight: 1
        $x_1_6 = "require('MeshAgent');" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

