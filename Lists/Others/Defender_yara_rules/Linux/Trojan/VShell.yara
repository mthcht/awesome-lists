rule Trojan_Linux_VShell_A_2147931808_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/VShell.A!MTB"
        threat_id = "2147931808"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "VShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {48 8b 94 24 b0 00 00 00 48 8b 32 90 48 8b 42 08 48 8b 76 40 31 db 31 c9 31 ff ff d6 48 8b 94 24 b0 00 00 00 48 89 94 24 80 00 00 00 44 0f 11 bc 24 d8 00 00 00 c6 44 24 3f 00 48 8b 94 24 28 01 00 00 48 8b 32 ff d6 48 8b 9c 24 d8 00 00 00 48 8b 84 24 80 00 00 00 48 8b 8c 24 e0 00 00 00 48 8b ac 24 30 01 00 00 48 81 c4 38 01 00 00}  //weight: 1, accuracy: High
        $x_1_2 = {48 8b 4a 10 48 8b 72 18 48 89 74 24 48 48 8b 52 08 48 89 54 24 50 48 8b 19 48 8b 49 08 48 89 4c 24 40 48 8d 05 e3 e0 05 00 0f 1f 00 e8 db e7 c2 ff 48 8b 5c 24 50 48 89 c1 48 8b 7c 24 40 31 f6 45 31 c0 4d 89 c1}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_VShell_B_2147943670_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/VShell.B!MTB"
        threat_id = "2147943670"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "VShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "2"
        strings_accuracy = "High"
    strings:
        $x_1_1 = {83 ff 1b 75 f6 b8 00 00 00 00 b9 01 00 00 00 4c 8d 1d 06 34 78 00 f0 41 0f b1 0b 75 de 48 8b 0d 6c 17 75 00 4c 8d 05 75 41 78 00 4c 8d 0d 0e fa ff ff 48 8b 05 f7 1b 75 00 ff e0}  //weight: 1, accuracy: High
        $x_1_2 = {48 85 c0 74 24 48 8b 38 48 8b 70 08 31 c0 48 8d 1d d4 f7 44 00 b9 0f 00 00 00 e8 ea 7b fe ff 48 83 c4 28 5d c3}  //weight: 1, accuracy: High
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_VShell_AMTB_2147970422_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/VShell!AMTB"
        threat_id = "2147970422"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "VShell"
        severity = "Critical"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "7"
        strings_accuracy = "High"
    strings:
        $x_3_1 = "s(BADINDEX).localhost.wmlscript/dev/stdin/etc/group/etc/hosts/etc/init//setgroups01234567891220703125127.0.0.1:6103515625" ascii //weight: 3
        $x_3_2 = "STREAMERROR://%sEventX: %dEventY: %dFocusOut {Format: %dGOMAXPROCSGOMEMLIMITGlagoliticHTTPHeaderHTTP_PROXYHeight: %dHost: %s" ascii //weight: 3
        $x_1_3 = "{{if .ReloadSignal}}ExecReload=/bin/kill -{{.ReloadSignal}} \"$MAINPID\"{{end}}" ascii //weight: 1
        $x_1_4 = "{{if .HasKillStanza}}kill signal INT{{end}}" ascii //weight: 1
        $x_1_5 = "kill $(get_pid)" ascii //weight: 1
    condition:
        (filesize < 20MB) and
        (
            ((2 of ($x_3_*) and 1 of ($x_1_*))) or
            (all of ($x*))
        )
}

rule Trojan_Linux_VShell_AR_2147984631_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/VShell.AR!MTB"
        threat_id = "2147984631"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "VShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_6_1 = "sEXqGgo3VF.X4cjN_Zty0J0" ascii //weight: 6
        $x_4_2 = "sEXqGgo3VF.(*iH7U_L_).WriteString" ascii //weight: 4
        $x_7_3 = "F2u1lllnTi.NXhQL4NCb6" ascii //weight: 7
        $x_3_4 = "h5laTi.(*XZi_JOCz0N).WriteTo" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

rule Trojan_Linux_VShell_AJ_2147984632_0
{
    meta:
        author = "defender2yara"
        detection_name = "Trojan:Linux/VShell.AJ!MTB"
        threat_id = "2147984632"
        type = "Trojan"
        platform = "Linux: Linux platform"
        family = "VShell"
        severity = "Critical"
        info = "MTB: Microsoft Threat Behavior"
        signature_type = "SIGNATURE_TYPE_ELFHSTR_EXT"
        threshold = "20"
        strings_accuracy = "High"
    strings:
        $x_6_1 = "sDL2u4V.Nadwt02RCt" ascii //weight: 6
        $x_4_2 = "hN1ZpzMlKU.FPxE6lhY_" ascii //weight: 4
        $x_7_3 = "sDL2u4V.(*QQI7FIRt4).Copy" ascii //weight: 7
        $x_3_4 = "A57SWtCMb.aDq7odDF9zAz.Write" ascii //weight: 3
    condition:
        (filesize < 20MB) and
        (all of ($x*))
}

