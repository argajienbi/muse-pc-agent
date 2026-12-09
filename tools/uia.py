"""Windows UI Automation tools (F-409): inspect_ui, click_element.

Uses built-in .NET UIAutomationClient via PowerShell with CREATE_NO_WINDOW
(zero extra Python dependencies required).
"""

from __future__ import annotations

import json
import subprocess
from typing import Any

from mcp.types import ToolAnnotations

import platform_os as pos
import security

try:
    import pyautogui  # type: ignore
except (Exception, SystemExit):
    pyautogui = None

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
RO = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
RW = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False)

_UIA_PS_SCRIPT = r"""
param([string]$TitleFilter = "", [int]$MaxElements = 80)
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
$ErrorActionPreference = 'SilentlyContinue'

$root = [System.Windows.Automation.AutomationElement]::RootElement
$target = $null

if ($TitleFilter) {
    $cond = New-Object System.Windows.Automation.PropertyCondition(
        [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
        [System.Windows.Automation.ControlType]::Window
    )
    $wins = $root.FindAll([System.Windows.Automation.TreeScope]::Children, $cond)
    foreach ($w in $wins) {
        $n = $w.Current.Name
        if ($n -and $n.ToLower().Contains($TitleFilter.ToLower())) {
            $target = $w
            break
        }
    }
} else {
    $focused = [System.Windows.Automation.AutomationElement]::FocusedElement
    $walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker
    $cur = $focused
    while ($cur -and $cur -ne $root) {
        if ($cur.Current.ControlType -eq [System.Windows.Automation.ControlType]::Window) {
            $target = $cur
            break
        }
        $cur = $walker.GetParent($cur)
    }
    if (-not $target) { $target = $focused }
}

if (-not $target) {
    Write-Output '{"error":"No matching window found","elements":[]}'
    exit 0
}

$winName = $target.Current.Name
$all = $target.FindAll(
    [System.Windows.Automation.TreeScope]::Descendants,
    [System.Windows.Automation.Condition]::TrueCondition
)

$items = New-Object System.Collections.ArrayList
foreach ($el in $all) {
    if ($items.Count -ge $MaxElements) { break }
    $c = $el.Current
    $name = ($c.Name + "").Trim()
    $aid = ($c.AutomationId + "").Trim()
    if (-not $name -and -not $aid) { continue }
    $r = $c.BoundingRectangle
    if ([double]::IsInfinity($r.Width) -or [double]::IsNaN($r.Width) -or $r.Width -le 1 -or $r.Height -le 1) { continue }
    $ctype = $c.ControlType.ProgrammaticName -replace '^ControlType\.', ''
    $cx = [int]($r.X + $r.Width / 2)
    $cy = [int]($r.Y + $r.Height / 2)
    [void]$items.Add([pscustomobject]@{
        type = $ctype
        name = $name
        id = $aid
        cx = $cx
        cy = $cy
        bounds = "$([int]$r.X),$([int]$r.Y),$([int]$r.Width)x$([int]$r.Height)"
        enabled = [bool]$c.IsEnabled
    })
}

$out = [pscustomobject]@{
    window = $winName
    count = $items.Count
    elements = $items
}
$out | ConvertTo-Json -Depth 4 -Compress
"""


def _query_ui_elements(window_title: str = "", max_elements: int = 80) -> dict[str, Any]:
    if not pos.IS_WINDOWS:
        return {
            "error": "Windows UI Automation (inspect_ui/click_element) is only available on Windows. "
            "On Linux, use take_screenshot(grid=True) + mouse_click or browser_* tools.",
            "elements": [],
        }
    max_elements = max(5, min(int(max_elements), 250))
    safe_title = window_title.replace("'", "''")
    cmd = (
        "[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
        f"& {{ {_UIA_PS_SCRIPT} }} -TitleFilter '{safe_title}' -MaxElements {max_elements}"
    )
    proc = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", cmd],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
        creationflags=CREATE_NO_WINDOW,
    )
    raw = (proc.stdout or "").strip()
    if not raw:
        return {"error": (proc.stderr or "Empty UIA response").strip(), "elements": []}
    try:
        data = json.loads(raw)
        if isinstance(data.get("elements"), dict):
            data["elements"] = [data["elements"]]
        return data
    except ValueError:
        return {"error": f"Failed to parse UIA JSON: {raw[:200]}", "elements": []}


def register(mcp) -> None:
    @mcp.tool(annotations=RO, structured_output=False)
    def inspect_ui(window_title: str = "", max_elements: int = 80) -> str:
        """Inspect interactive UI controls (buttons, inputs, tabs, menus) via Windows UI Automation.

        Supported platforms: Windows desktop only (.NET UIAutomationClient; unavailable on Linux or headless sessions).
        Much more reliable than guessing pixel coordinates from screenshots on Windows.

        Args:
            window_title: Partial title of window to inspect (empty = currently focused window).
            max_elements: Maximum UI controls to list (default 80, max 250).
        """
        data = _query_ui_elements(window_title=window_title, max_elements=max_elements)
        if data.get("error"):
            return f"ERROR: {data['error']}"
        elems = data.get("elements") or []
        if not elems:
            return f"Window: {data.get('window', '?')}\n(no visible named UI elements found)"
        lines = [f"Window: {data.get('window', '?')} ({len(elems)} elements)"]
        for el in elems:
            aid = f" id={el['id']}" if el.get("id") else ""
            dis = " [DISABLED]" if not el.get("enabled", True) else ""
            lines.append(
                f"  [{el['type']:12s}] {el['name']!r}{aid}  center=({el['cx']},{el['cy']})  bounds={el['bounds']}{dis}"
            )
        return "\n".join(lines)

    @mcp.tool(annotations=RW, structured_output=False)
    def click_element(
        name: str,
        window_title: str = "",
        control_type: str = "",
        double: bool = False,
    ) -> str:
        """Find a Windows UI element by accessible name (or AutomationId) and click its center.

        Supported platforms: Windows desktop only (.NET UIAutomationClient; unavailable on Linux or headless sessions).

        Args:
            name: Substring matching the element's Name or AutomationId (case-insensitive).
            window_title: Optional partial window title (empty = focused window).
            control_type: Optional ControlType filter (e.g. 'Button', 'Edit', 'MenuItem', 'TabItem').
            double: Perform a double-click if true.
        """
        data = _query_ui_elements(window_title=window_title, max_elements=200)
        if data.get("error"):
            return f"ERROR: {data['error']}"
        needle = name.strip().lower()
        ctype_low = control_type.strip().lower()
        match = None
        for el in data.get("elements") or []:
            if ctype_low and str(el.get("type", "")).lower() != ctype_low:
                continue
            el_name = str(el.get("name", "")).lower()
            el_id = str(el.get("id", "")).lower()
            if needle in el_name or (el_id and needle in el_id):
                match = el
                break
        if not match:
            return f"ERROR: UI element matching {name!r} not found in window {data.get('window', '?')!r}"

        if pyautogui is None:
            return "ERROR: pyautogui is not available in this session."
        cx, cy = int(match["cx"]), int(match["cy"])
        pyautogui.moveTo(cx, cy, duration=0.12)
        pyautogui.click(clicks=2 if double else 1, interval=0.08)
        security.audit_log(
            "click_element",
            f"window={data.get('window', '')!r} type={match['type']} name={match['name']!r} at=({cx},{cy})",
        )
        return f"OK: clicked [{match['type']}] {match['name']!r} at ({cx},{cy}) in {data.get('window', '?')!r}"
