#region --- Chart Generation Helpers ---
# Generates PNG charts using System.Drawing (built-in Windows, no extra modules needed).
# Each function returns a Base64-encoded PNG string for embedding via PScribo Image cmdlet.
#
# Usage in a section:
#   $b64 = New-AbrMfaDonutChart -MfaCapable 180 -NotCapable 20 -PhishResistant 40
#   if ($b64) { Image -Text 'MFA Coverage' -Base64 $b64 -Percent 70 -Align Center }

function New-AbrDonutChart {
    <#
    .SYNOPSIS
    Renders a donut chart from an ordered array of [Label, Value, Color] tuples.
    Returns Base64-encoded PNG string, or $null if System.Drawing is unavailable.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [array]   $Segments,   # @(@{Label='x';Value=n;Color='#hex'}, ...)
        [Parameter(Mandatory)] [string]  $CentreText, # big number/% in centre
        [string]  $SubText    = '',                   # smaller label below centre
        [string]  $Title      = '',
        [int]     $Width      = 520,
        [int]     $Height     = 300
    )

    try { Add-Type -AssemblyName System.Drawing -ErrorAction Stop }
    catch { return $null }

    $bmp = [System.Drawing.Bitmap]::new($Width, $Height)
    $gfx = [System.Drawing.Graphics]::FromImage($bmp)
    $gfx.SmoothingMode   = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $gfx.TextRenderingHint = [System.Drawing.Text.TextRenderingHint]::AntiAliasGridFit
    $gfx.Clear([System.Drawing.Color]::White)

    $total = ($Segments | Measure-Object -Property Value -Sum).Sum
    if ($total -le 0) { $gfx.Dispose(); $bmp.Dispose(); return $null }

    # Donut geometry
    $cx = [int]($Height / 2)
    $cy = [int]($Height / 2)
    $r  = [int]($Height / 2) - 18
    $hole = [int]($r * 0.58)
    $rect = [System.Drawing.RectangleF]::new($cx - $r, $cy - $r, $r * 2, $r * 2)

    # Draw title
    if ($Title) {
        $titleFont = [System.Drawing.Font]::new('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
        $gfx.DrawString($Title, $titleFont, [System.Drawing.Brushes]::DimGray,
            [System.Drawing.PointF]::new(8, 6))
        $titleFont.Dispose()
    }

    # Draw segments
    $startAngle = -90.0
    foreach ($seg in $Segments) {
        if ($seg.Value -le 0) { continue }
        $sweep = [float](($seg.Value / $total) * 360.0)
        $color = [System.Drawing.ColorTranslator]::FromHtml($seg.Color)
        $brush = [System.Drawing.SolidBrush]::new($color)
        $gfx.FillPie($brush, $rect, $startAngle, $sweep)
        $brush.Dispose()
        $startAngle += $sweep
    }

    # Draw thin separators between segments
    $sepPen = [System.Drawing.Pen]::new([System.Drawing.Color]::White, 2)
    $startAngle = -90.0
    foreach ($seg in $Segments) {
        if ($seg.Value -le 0) { continue }
        $sweep = [float](($seg.Value / $total) * 360.0)
        $rad   = ($startAngle * [Math]::PI) / 180.0
        $x2 = $cx + [int]($r * [Math]::Cos($rad))
        $y2 = $cy + [int]($r * [Math]::Sin($rad))
        $gfx.DrawLine($sepPen, $cx, $cy, $x2, $y2)
        $startAngle += $sweep
    }
    $sepPen.Dispose()

    # Draw white hole (donut effect)
    $holeBrush = [System.Drawing.SolidBrush]::new([System.Drawing.Color]::White)
    $holeRect  = [System.Drawing.RectangleF]::new($cx - $hole, $cy - $hole, $hole * 2, $hole * 2)
    $gfx.FillEllipse($holeBrush, $holeRect)
    $holeBrush.Dispose()

    # Centre text
    $bigFont  = [System.Drawing.Font]::new('Segoe UI', 22, [System.Drawing.FontStyle]::Bold)
    $subFont  = [System.Drawing.Font]::new('Segoe UI', 8,  [System.Drawing.FontStyle]::Regular)
    $centreTextBrush = [System.Drawing.SolidBrush]::new([System.Drawing.Color]::FromArgb(50,50,50))

    $bigSize = $gfx.MeasureString($CentreText, $bigFont)
    $bigX    = $cx - ($bigSize.Width  / 2)
    $bigY    = $cy - ($bigSize.Height / 2) + (if ($SubText) { -6 } else { 0 })
    $gfx.DrawString($CentreText, $bigFont, $centreTextBrush, [System.Drawing.PointF]::new($bigX, $bigY))

    if ($SubText) {
        $subSize = $gfx.MeasureString($SubText, $subFont)
        $subX    = $cx - ($subSize.Width / 2)
        $gfx.DrawString($SubText, $subFont, [System.Drawing.Brushes]::Gray,
            [System.Drawing.PointF]::new($subX, $bigY + $bigSize.Height - 2))
    }
    $bigFont.Dispose(); $subFont.Dispose(); $centreTextBrush.Dispose()

    # Legend (right side)
    $legX    = ($Height) + 16
    $legY    = 28
    $legFont = [System.Drawing.Font]::new('Segoe UI', 8)
    $legValFont = [System.Drawing.Font]::new('Segoe UI', 8, [System.Drawing.FontStyle]::Bold)
    foreach ($seg in $Segments) {
        if ($seg.Value -le 0) { continue }
        $color = [System.Drawing.ColorTranslator]::FromHtml($seg.Color)
        $swatch = [System.Drawing.SolidBrush]::new($color)
        $gfx.FillRectangle($swatch, $legX, $legY + 2, 12, 12)
        $swatch.Dispose()
        $pct = [math]::Round(($seg.Value / $total) * 100, 0)
        $gfx.DrawString("$($seg.Label)", $legFont, [System.Drawing.Brushes]::DimGray,
            [System.Drawing.PointF]::new($legX + 18, $legY))
        $gfx.DrawString("$($seg.Value) ($pct%)", $legValFont, [System.Drawing.Brushes]::Black,
            [System.Drawing.PointF]::new($legX + 18, $legY + 13))
        $legY += 36
    }
    $legFont.Dispose(); $legValFont.Dispose()

    # Encode
    $ms = [System.IO.MemoryStream]::new()
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    $b64 = [System.Convert]::ToBase64String($ms.ToArray())
    $ms.Dispose(); $gfx.Dispose(); $bmp.Dispose()
    return $b64
}


function New-AbrRadarChart {
    <#
    .SYNOPSIS
    Renders a radar/spider chart for Security Posture with one axis per section.
    Each axis shows % of compliance checks passing (OK) for that section.
    Returns Base64-encoded PNG string, or $null on error.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [hashtable] $Scores,   # @{ 'MFA' = 85; 'Conditional Access' = 60; ... }
        [string] $Title  = 'Identity Security Posture',
        [string] $Framework = 'E8',
        [int]    $Width  = 520,
        [int]    $Height = 420
    )

    try { Add-Type -AssemblyName System.Drawing -ErrorAction Stop }
    catch { return $null }

    $bmp = [System.Drawing.Bitmap]::new($Width, $Height)
    $gfx = [System.Drawing.Graphics]::FromImage($bmp)
    $gfx.SmoothingMode    = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $gfx.TextRenderingHint = [System.Drawing.Text.TextRenderingHint]::AntiAliasGridFit
    $gfx.Clear([System.Drawing.Color]::White)

    # Title
    $titleFont = [System.Drawing.Font]::new('Segoe UI', 10, [System.Drawing.FontStyle]::Bold)
    $titleSize = $gfx.MeasureString($Title, $titleFont)
    $gfx.DrawString($Title, $titleFont, [System.Drawing.Brushes]::DimGray,
        [System.Drawing.PointF]::new(($Width - $titleSize.Width) / 2, 8))
    $titleFont.Dispose()

    $labels = @($Scores.Keys)
    $n      = $labels.Count
    if ($n -lt 3) { $gfx.Dispose(); $bmp.Dispose(); return $null }

    $cx     = [int]($Width * 0.46)
    $cy     = [int]($Height * 0.52)
    $maxR   = [int]([Math]::Min($cx, $cy) * 0.72)

    # Draw grid rings (20%, 40%, 60%, 80%, 100%)
    $gridPen  = [System.Drawing.Pen]::new([System.Drawing.Color]::FromArgb(200,200,210), 1)
    $gridFont = [System.Drawing.Font]::new('Segoe UI', 6.5)
    foreach ($ring in @(20, 40, 60, 80, 100)) {
        $rr = [int]($maxR * $ring / 100)
        $pts = 0..($n-1) | ForEach-Object {
            $angle = (2 * [Math]::PI * $_ / $n) - ([Math]::PI / 2)
            [System.Drawing.PointF]::new(
                $cx + [float]($rr * [Math]::Cos($angle)),
                $cy + [float]($rr * [Math]::Sin($angle))
            )
        }
        for ($i = 0; $i -lt $n; $i++) {
            $gfx.DrawLine($gridPen, $pts[$i], $pts[($i + 1) % $n])
        }
        # Ring label
        $label = "$ring%"
        $lSize = $gfx.MeasureString($label, $gridFont)
        $gfx.DrawString($label, $gridFont, [System.Drawing.Brushes]::LightGray,
            [System.Drawing.PointF]::new($cx - ($lSize.Width/2), $cy - $rr - $lSize.Height + 2))
    }
    $gridPen.Dispose()

    # Draw axis spokes
    $spokePen = [System.Drawing.Pen]::new([System.Drawing.Color]::FromArgb(180,180,195), 1)
    for ($i = 0; $i -lt $n; $i++) {
        $angle = (2 * [Math]::PI * $i / $n) - ([Math]::PI / 2)
        $x2 = $cx + [float]($maxR * [Math]::Cos($angle))
        $y2 = $cy + [float]($maxR * [Math]::Sin($angle))
        $gfx.DrawLine($spokePen, $cx, $cy, $x2, $y2)
    }
    $spokePen.Dispose()

    # Draw data polygon
    $dataColor  = if ($Framework -eq 'E8') { '#1a6eb5' } else { '#e87722' }
    $dataHtml   = [System.Drawing.ColorTranslator]::FromHtml($dataColor)
    $fillColor  = [System.Drawing.Color]::FromArgb(60, $dataHtml.R, $dataHtml.G, $dataHtml.B)
    $fillBrush  = [System.Drawing.SolidBrush]::new($fillColor)
    $outlinePen = [System.Drawing.Pen]::new($dataHtml, 2)
    $dotBrush   = [System.Drawing.SolidBrush]::new($dataHtml)

    $dataPts = 0..($n-1) | ForEach-Object {
        $score  = [math]::Max(0, [math]::Min(100, [int]($Scores[$labels[$_]])))
        $rr     = [float]($maxR * $score / 100)
        $angle  = (2 * [Math]::PI * $_ / $n) - ([Math]::PI / 2)
        [System.Drawing.PointF]::new(
            $cx + [float]($rr * [Math]::Cos($angle)),
            $cy + [float]($rr * [Math]::Sin($angle))
        )
    }

    $gfx.FillPolygon($fillBrush, $dataPts)
    for ($i = 0; $i -lt $n; $i++) {
        $gfx.DrawLine($outlinePen, $dataPts[$i], $dataPts[($i + 1) % $n])
    }
    # Draw dots at each vertex
    foreach ($pt in $dataPts) {
        $gfx.FillEllipse($dotBrush, $pt.X - 4, $pt.Y - 4, 8, 8)
    }
    $fillBrush.Dispose(); $outlinePen.Dispose(); $dotBrush.Dispose(); $gridFont.Dispose()

    # Draw axis labels + score badges
    $labelFont = [System.Drawing.Font]::new('Segoe UI', 7.5, [System.Drawing.FontStyle]::Bold)
    $badgeFont = [System.Drawing.Font]::new('Segoe UI', 7)
    $padding   = 20

    for ($i = 0; $i -lt $n; $i++) {
        $angle  = (2 * [Math]::PI * $i / $n) - ([Math]::PI / 2)
        $lx     = $cx + [float](($maxR + $padding) * [Math]::Cos($angle))
        $ly     = $cy + [float](($maxR + $padding) * [Math]::Sin($angle))
        $label  = $labels[$i]
        $score  = [int]($Scores[$label])
        $lSize  = $gfx.MeasureString($label, $labelFont)

        # Position label based on quadrant
        $drawX = if ($lx -lt $cx - 10) { $lx - $lSize.Width } elseif ($lx -gt $cx + 10) { $lx } else { $lx - $lSize.Width/2 }
        $drawY = if ($ly -lt $cy - 10) { $ly - $lSize.Height - 2 } else { $ly + 2 }

        # Score colour
        $scoreColor = if ($score -ge 80) { [System.Drawing.Color]::FromArgb(46,139,87) }
                      elseif ($score -ge 50) { [System.Drawing.Color]::FromArgb(204,102,0) }
                      else { [System.Drawing.Color]::FromArgb(180,30,30) }
        $scoreBrush = [System.Drawing.SolidBrush]::new($scoreColor)

        $gfx.DrawString($label, $labelFont, [System.Drawing.Brushes]::DimGray,
            [System.Drawing.PointF]::new($drawX, $drawY))
        $scoreText = "$score%"
        $sSize = $gfx.MeasureString($scoreText, $badgeFont)
        $gfx.DrawString($scoreText, $badgeFont, $scoreBrush,
            [System.Drawing.PointF]::new($drawX + ($lSize.Width - $sSize.Width)/2, $drawY + $lSize.Height - 1))
        $scoreBrush.Dispose()
    }
    $labelFont.Dispose(); $badgeFont.Dispose()

    # Legend
    $legFont  = [System.Drawing.Font]::new('Segoe UI', 7.5)
    $legLabel = if ($Framework -eq 'E8') { 'ACSC E8 Score' } else { 'CIS M365 Score' }
    $legX = $Width - 130; $legY = $Height - 50
    $swatchBrush = [System.Drawing.SolidBrush]::new($dataHtml)
    $gfx.FillRectangle($swatchBrush, $legX, $legY + 2, 12, 12)
    $swatchBrush.Dispose()
    $gfx.DrawString($legLabel, $legFont, [System.Drawing.Brushes]::DimGray,
        [System.Drawing.PointF]::new($legX + 16, $legY))
    $legFont.Dispose()

    # Encode
    $ms  = [System.IO.MemoryStream]::new()
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    $b64 = [System.Convert]::ToBase64String($ms.ToArray())
    $ms.Dispose(); $gfx.Dispose(); $bmp.Dispose()
    return $b64
}


function New-AbrSecurityPostureRadar {
    <#
    .SYNOPSIS
    Calculates per-section compliance scores from E8AllChecks or CISAllChecks
    and renders a radar chart. Called from Get-AbrEntraIDSecurityPosture.
    Returns Base64 PNG or $null.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [System.Collections.ArrayList] $Checks,
        [string] $Framework = 'E8',
        [string] $Title = 'Identity Security Posture'
    )

    if (-not $Checks -or $Checks.Count -eq 0) { return $null }

    # Group by Section, calculate % OK
    $sectionField  = if ($Framework -eq 'E8') { 'ML' } else { 'Level' }
    $scores = [ordered]@{}

    $sections = $Checks | Select-Object -ExpandProperty Section -Unique | Sort-Object
    foreach ($sec in $sections) {
        $secChecks = @($Checks | Where-Object { $_.Section -eq $sec })
        $total     = $secChecks.Count
        $ok        = @($secChecks | Where-Object { $_.Status -like '*\[OK\]*' -or $_.Status -eq '[OK]' }).Count
        $scores[$sec] = if ($total -gt 0) { [math]::Round(($ok / $total) * 100, 0) } else { 0 }
    }

    if ($scores.Count -lt 3) { return $null }
    return New-AbrRadarChart -Scores $scores -Framework $Framework -Title $Title
}
#endregion
