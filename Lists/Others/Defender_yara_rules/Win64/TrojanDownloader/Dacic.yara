rule TrojanDownloader_Win64_Dacic_A_2147985031_0
{
    meta:
        author = "defender2yara"
        detection_name = "TrojanDownloader:Win64/Dacic.A!MTB"
        threat_id = "2147985031"
        type = "TrojanDownloader"
        platform = "Win64: Windows 64-bit platform"
        family = "Dacic"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "100"
        strings_accuracy = "High"
    strings:
        $x_40_1 = "load_shellcode.constprop.0" ascii //weight: 40
        $x_30_2 = "run_cmd_hidden.constprop.0" ascii //weight: 30
        $x_20_3 = "av_kill_round" ascii //weight: 20
        $x_10_4 = "install_agent_thread" ascii //weight: 10
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

