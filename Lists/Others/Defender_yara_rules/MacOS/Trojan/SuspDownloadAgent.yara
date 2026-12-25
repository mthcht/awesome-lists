rule Trojan_MacOS_SuspDownloadAgent_A_2147949229_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:MacOS/SuspDownloadAgent.A"
        threat_id = "2147949229"
        type = "Trojan"
        platform = "MacOS: "
        family = "SuspDownloadAgent"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_MACHOHSTR_EXT"
        threshold = "10"
        strings_accuracy = "High"
    strings:
        $x_2_1 = "checkFileAndDownloadIfNeeded" ascii //weight: 2
        $x_2_2 = "fetchRemoteMD5" ascii //weight: 2
        $x_2_3 = "decryptData" ascii //weight: 2
        $x_2_4 = "writeDataToFile" ascii //weight: 2
        $x_2_5 = "ensureExecutablePermissions" ascii //weight: 2
        $x_1_6 = "runFileInBackground" ascii //weight: 1
        $x_1_7 = "verify_sudo_password" ascii //weight: 1
        $x_1_8 = "read_password" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((4 of ($x_2_*) and 2 of ($x_1_*))) or
            ((5 of ($x_2_*))) or
            (all of ($x*))
        )
}

