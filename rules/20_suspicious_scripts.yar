// Copyright (c) 2026 Eng. Abdullah (meem-code). All rights reserved.
/*
  SILENT GUARD – bundled rule set: script-based droppers and download cradles.
  Requires at least two independent indicators to limit false positives.
*/

rule SG_Script_PowerShell_Download_Cradle
{
    meta:
        description = "Script combines in-memory execution with remote download or encoded payload"
        verdict = "suspicious"
        severity = "medium"
    strings:
        $exec1 = "Invoke-Expression" nocase ascii wide
        $exec2 = /\bIEX\s*\(/ nocase ascii wide
        $dl1 = "DownloadString" nocase ascii wide
        $dl2 = "DownloadData" nocase ascii wide
        $dl3 = "Net.WebClient" nocase ascii wide
        $dl4 = "Invoke-WebRequest" nocase ascii wide
        $b64 = "FromBase64String" nocase ascii wide
        $enc = /-(e|en|enc|encodedcommand)\s+[A-Za-z0-9+\/=]{40,}/ nocase ascii wide
        $hidden = /-w(indowstyle)?\s+hidden/ nocase ascii wide
    condition:
        filesize < 5MB and
        (1 of ($exec*)) and (1 of ($dl*) or $b64 or $enc) and
        (2 of ($dl*, $b64, $enc, $hidden) or ($hidden and 1 of ($dl*)))
}

rule SG_Office_AutoExec_Shell
{
    meta:
        description = "Office document macro with auto-execution and shell launch"
        verdict = "suspicious"
        severity = "medium"
    strings:
        $ole = { D0 CF 11 E0 A1 B1 1A E1 }
        $auto1 = "AutoOpen" nocase ascii wide
        $auto2 = "Document_Open" nocase ascii wide
        $auto3 = "Workbook_Open" nocase ascii wide
        $shell1 = "WScript.Shell" nocase ascii wide
        $shell2 = "Shell(" nocase ascii wide
        $shell3 = "powershell" nocase ascii wide
        $shell4 = "CreateObject(\"MSXML2.XMLHTTP\")" nocase ascii wide
    condition:
        $ole at 0 and 1 of ($auto*) and 2 of ($shell*)
}
