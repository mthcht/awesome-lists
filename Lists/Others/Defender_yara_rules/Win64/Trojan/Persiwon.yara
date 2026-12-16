rule Trojan_Win64_Persiwon_A_2147984397_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Win64/Persiwon.A"
        threat_id = "2147984397"
        type = "Trojan"
        platform = "Win64: Windows 64-bit platform"
        family = "Persiwon"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "9"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "perst/win/src/pkg/agent" ascii //weight: 1
        $x_1_2 = "perst/win/src/pkg/server" ascii //weight: 1
        $x_1_3 = "DisableIOAVProtection" ascii //weight: 1
        $x_1_4 = "perst/win/src/pkg/downloader.DownloadFile" ascii //weight: 1
        $x_1_5 = "perst/win/src/pkg/lateral.VerifyProcessRunning" ascii //weight: 1
        $x_1_6 = "perst/win/src/pkg/scanning.ScanClassANetwork" ascii //weight: 1
        $x_1_7 = "perst/win/src/pkg/persistence.ensureDefenderDisabled" ascii //weight: 1
        $x_1_8 = "perst/win/src/pkg/process.detectMiningViaTasklist" ascii //weight: 1
        $x_1_9 = "perst/win/src/pkg/credentials.NewCredentialHarvester" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

