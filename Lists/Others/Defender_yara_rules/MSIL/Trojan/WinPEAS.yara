rule Trojan_MSIL_WinPEAS_AW_2147984214_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/WinPEAS.AW!MTB"
        threat_id = "2147984214"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "WinPEAS"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "17"
        strings_accuracy = "High"
    strings:
        $x_1_1 = "WinPEAS-ng" ascii //weight: 1
        $x_1_2 = "winPEAS.KnownFileCreds.Vault" ascii //weight: 1
        $x_1_3 = "winPEAS.KnownFileCreds.Browsers" ascii //weight: 1
        $x_1_4 = "winPEAS.Info.UserInfo.LogonSessions" ascii //weight: 1
        $x_1_5 = "winPEAS.Info.UserInfo.Token" ascii //weight: 1
        $x_1_6 = "winPEAS.Info.EventsInfo.Logon" ascii //weight: 1
        $x_1_7 = "winPEAS.Info.CloudInfo" ascii //weight: 1
        $x_1_8 = "winPEAS.Info.ProcessInfo" ascii //weight: 1
        $x_1_9 = "winPEAS.Info.ServicesInfo" ascii //weight: 1
        $x_1_10 = "winPEAS.Info.NetworkInfo" ascii //weight: 1
        $x_1_11 = "winPEAS.Helpers.AppLocker" ascii //weight: 1
        $x_1_12 = "winPEAS.Info.WindowsCreds" ascii //weight: 1
        $x_1_13 = "winPEAS.Info.SystemInfo.PowerShell" ascii //weight: 1
        $x_1_14 = "winPEAS.Info.EventsInfo.ProcessCreation.ProcessCreationEventInfo>.GetEnumerator" ascii //weight: 1
        $x_1_15 = "winPEAS.Info.UserInfo.LogonSessions.LogonSessionsInfo>.GetEnumerator" ascii //weight: 1
        $x_1_16 = "winPEAS.Info.EventsInfo.Logon.ExplicitLogonEventInfo>.GetEnumerator" ascii //weight: 1
        $x_1_17 = "winPEAS.TaskScheduler.TaskFolder>.GetEnumerator" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

