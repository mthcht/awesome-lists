rule Trojan_MSIL_NodeRemote_A_2147983717_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/NodeRemote.A!AMTB"
        threat_id = "2147983717"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "NodeRemote"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "16"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "NodeRemote_Installer_Mutex" ascii //weight: 3
        $x_3_2 = "PyUpdate_Installer_Mutex" ascii //weight: 3
        $x_3_3 = "SUPER_ADMIN_KEY=" ascii //weight: 3
        $x_2_4 = "Another installer instance is already running. Exiting." ascii //weight: 2
        $x_2_5 = "NodeRemoteInstaller/1.0" ascii //weight: 2
        $x_2_6 = "PyUpdateInstaller/1.0" ascii //weight: 2
        $x_2_7 = "https://tool.ncsgo.workers.dev/static/main.js" ascii //weight: 2
        $x_2_8 = "nodeupdate.vbs" ascii //weight: 2
        $x_2_9 = "launcher.vbs" ascii //weight: 2
        $x_2_10 = "Failed to write VBS launcher" ascii //weight: 2
        $x_2_11 = "Downloaded main.js from: {0} ({1} bytes)" ascii //weight: 2
    condition:
        (filesize < 20MB) and
        (
            ((8 of ($x_2_*))) or
            ((1 of ($x_3_*) and 7 of ($x_2_*))) or
            ((2 of ($x_3_*) and 5 of ($x_2_*))) or
            ((3 of ($x_3_*) and 4 of ($x_2_*))) or
            (all of ($x*))
        )
}

rule Trojan_MSIL_NodeRemote_B_2147983718_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MSIL/NodeRemote.B!AMTB"
        threat_id = "2147983718"
        type = "Trojan"
        platform = "MSIL: .NET intermediate language scripts"
        family = "NodeRemote"
        severity = "Critical"
        info = "AMTB: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_PEHSTR_EXT"
        threshold = "17"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "configure requires: <installDir> <key> <userName> <userSid>" ascii //weight: 3
        $x_3_2 = "SUPER_ADMIN_KEY=" ascii //weight: 3
        $x_3_3 = "original.pdf extracted to Documents" ascii //weight: 3
        $x_3_4 = "schtasks failed ({0}): {1}{2}" ascii //weight: 3
        $x_2_5 = "Configure: user SID is empty" ascii //weight: 2
        $x_2_6 = "Rollback task cleanup attempted:" ascii //weight: 2
        $x_2_7 = "KillNode skip process {0}: {1}" ascii //weight: 2
        $x_1_8 = "launcher.vbs" ascii //weight: 1
        $x_1_9 = "InstallerActions.exe" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((3 of ($x_3_*) and 3 of ($x_2_*) and 2 of ($x_1_*))) or
            ((4 of ($x_3_*) and 2 of ($x_2_*) and 1 of ($x_1_*))) or
            ((4 of ($x_3_*) and 3 of ($x_2_*))) or
            (all of ($x*))
        )
}

