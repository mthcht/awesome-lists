rule Trojan_PowerShell_IISPowerShellExec_A_2147984244_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:PowerShell/IISPowerShellExec.A!cmd"
        threat_id = "2147984244"
        type = "Trojan"
        platform = "PowerShell: "
        family = "IISPowerShellExec"
        severity = "Critical"
        info = "cmd: an internal category used to refer to some threats"
        signature_type = "SIGNATURE_TYPE_CMDHSTR_EXT"
        threshold = "4"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {5c 00 70 00 6f 00 77 00 65 00 72 00 73 00 68 00 65 00 6c 00 6c 00 2e 00 65 00 78 00 65 00 00 00}  //weight: 1, accuracy: High
        $x_1_2 = {5c 00 70 00 77 00 73 00 68 00 2e 00 65 00 78 00 65 00 00 00}  //weight: 1, accuracy: High
        $x_1_3 = "iex" wide //weight: 1
        $x_1_4 = "invoke-expression" wide //weight: 1
        $x_1_5 = "irm" wide //weight: 1
        $x_1_6 = "invoke-restmethod" wide //weight: 1
        $x_1_7 = "iwr" wide //weight: 1
        $x_1_8 = "invoke-webrequest" wide //weight: 1
        $x_1_9 = ".downloadstring(" wide //weight: 1
        $x_1_10 = ".getresponse(" wide //weight: 1
        $x_1_11 = "http" wide //weight: 1
        $x_1_12 = "frombase64string(" wide //weight: 1
        $x_1_13 = ".getstring(" wide //weight: 1
        $x_1_14 = ".readtoend(" wide //weight: 1
    condition:
        (filesize < 20MB) and
        (4 of ($x*))
}

