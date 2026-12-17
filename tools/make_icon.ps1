# 生成 NetGate 图标（多尺寸 .ico + 运行时可用的原始 RGBA）。
#
# 设计：圆角方块（对角渐变，与程序里的 R_LG 圆角一致）+ 白色盾牌。
# 所有尺寸都先按 4 倍超采样绘制再降采样，保证 16px 也不糊边。
#
# 用法：powershell -ExecutionPolicy Bypass -File tools\make_icon.ps1

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$outDir = Join-Path $root 'assets'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

$SIZES = @(16, 20, 24, 32, 40, 48, 64, 128, 256)

function New-RoundedPath([single]$x, [single]$y, [single]$w, [single]$h, [single]$r) {
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = [single]($r * 2)
    $path.AddArc($x, $y, $d, $d, [single]180, [single]90)
    $path.AddArc([single]($x + $w - $d), $y, $d, $d, [single]270, [single]90)
    $path.AddArc([single]($x + $w - $d), [single]($y + $h - $d), $d, $d, [single]0, [single]90)
    $path.AddArc($x, [single]($y + $h - $d), $d, $d, [single]90, [single]90)
    $path.CloseFigure()
    return $path
}

function New-IconBitmap([int]$size) {
    $ss = 4
    $big = $size * $ss

    $bmp = New-Object System.Drawing.Bitmap $big, $big, ([System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.CompositingQuality = [System.Drawing.Drawing2D.CompositingQuality]::HighQuality
    $g.Clear([System.Drawing.Color]::Transparent)

    # 背景：圆角方块 + 对角渐变
    $pad = [single]($big * 0.035)
    $side = [single]($big - 2 * $pad)
    $radius = [single]($side * 0.24)
    $bgPath = New-RoundedPath $pad $pad $side $side $radius
    $rect = New-Object System.Drawing.RectangleF $pad, $pad, $side, $side
    $c1 = [System.Drawing.Color]::FromArgb(255, 122, 160, 255)
    $c2 = [System.Drawing.Color]::FromArgb(255, 42, 72, 178)
    $brush = New-Object System.Drawing.Drawing2D.LinearGradientBrush $rect, $c1, $c2, ([single]55)
    $g.FillPath($brush, $bgPath)

    # 顶部一层很淡的高光，避免大尺寸显得死板
    $glossRect = New-Object System.Drawing.RectangleF $pad, $pad, $side, ([single]($side * 0.55))
    $glossPath = New-RoundedPath $pad $pad $side ([single]($side * 0.55)) $radius
    $gloss = New-Object System.Drawing.Drawing2D.LinearGradientBrush $glossRect, ([System.Drawing.Color]::FromArgb(38, 255, 255, 255)), ([System.Drawing.Color]::FromArgb(0, 255, 255, 255)), ([single]90)
    $g.FillPath($gloss, $glossPath)

    # 盾牌：先填充，再用同色粗描边 + 圆角连接把尖角磨圆
    $cx = [single]($big / 2)
    $pts = @(
        (New-Object System.Drawing.PointF ([single]($cx - 0.208 * $big)), ([single](0.262 * $big))),
        (New-Object System.Drawing.PointF ([single]($cx + 0.208 * $big)), ([single](0.262 * $big))),
        (New-Object System.Drawing.PointF ([single]($cx + 0.208 * $big)), ([single](0.505 * $big))),
        (New-Object System.Drawing.PointF $cx, ([single](0.772 * $big))),
        (New-Object System.Drawing.PointF ([single]($cx - 0.208 * $big)), ([single](0.505 * $big)))
    )
    $shield = New-Object System.Drawing.Drawing2D.GraphicsPath
    $shield.AddPolygon([System.Drawing.PointF[]]$pts)
    $white = [System.Drawing.Color]::FromArgb(255, 255, 255, 255)
    $whiteBrush = New-Object System.Drawing.SolidBrush $white
    $g.FillPath($whiteBrush, $shield)

    $pen = New-Object System.Drawing.Pen $white, ([single](0.05 * $big))
    $pen.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round
    $g.DrawPath($pen, $shield)

    # 盾牌中间的一道“闸门”缺口：用背景主色画圆角横条
    $slotW = [single](0.20 * $big)
    $slotH = [single](0.048 * $big)
    $slotX = [single]($cx - $slotW / 2)
    $slotY = [single](0.455 * $big)
    $slotPath = New-RoundedPath $slotX $slotY $slotW $slotH ([single]($slotH / 2))
    $slotBrush = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(255, 58, 92, 200))
    $g.FillPath($slotBrush, $slotPath)

    $g.Dispose()

    # 降采样
    $small = New-Object System.Drawing.Bitmap $size, $size, ([System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g2 = [System.Drawing.Graphics]::FromImage($small)
    $g2.CompositingMode = [System.Drawing.Drawing2D.CompositingMode]::SourceCopy
    $g2.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g2.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $dst = New-Object System.Drawing.Rectangle 0, 0, $size, $size
    $g2.DrawImage($bmp, $dst, 0, 0, $big, $big, [System.Drawing.GraphicsUnit]::Pixel)
    $g2.Dispose()
    $bmp.Dispose()

    return $small
}

function Get-PngBytes([System.Drawing.Bitmap]$bmp) {
    $ms = New-Object System.IO.MemoryStream
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    return $ms.ToArray()
}

# ---- 逐尺寸渲染 ----
$images = @()
foreach ($s in $SIZES) {
    $bmp = New-IconBitmap $s
    $bytes = Get-PngBytes $bmp
    $images += , @($s, $bytes)
    if ($s -eq 256) {
        $bmp.Save((Join-Path $outDir 'icon_preview.png'), [System.Drawing.Imaging.ImageFormat]::Png)
    }
    $bmp.Dispose()
    Write-Host ("  {0,3}px  {1,6} B" -f $s, $bytes.Length)
}

# ---- 打包 ICO（每项都是 PNG 压缩，Vista 及以上原生支持）----
$ms = New-Object System.IO.MemoryStream
$bw = New-Object System.IO.BinaryWriter $ms
$bw.Write([uint16]0)                 # reserved
$bw.Write([uint16]1)                 # type = icon
$bw.Write([uint16]$images.Count)

$offset = 6 + 16 * $images.Count
foreach ($img in $images) {
    $s = $img[0]
    $data = [byte[]]$img[1]
    $dim = if ($s -ge 256) { 0 } else { $s }
    $bw.Write([byte]$dim)
    $bw.Write([byte]$dim)
    $bw.Write([byte]0)
    $bw.Write([byte]0)
    $bw.Write([uint16]1)
    $bw.Write([uint16]32)
    $bw.Write([uint32]$data.Length)
    $bw.Write([uint32]$offset)
    $offset += $data.Length
}
foreach ($img in $images) {
    $bw.Write([byte[]]$img[1])
}
$bw.Flush()
$icoPath = Join-Path $outDir 'netgate.ico'
[IO.File]::WriteAllBytes($icoPath, $ms.ToArray())
$bw.Dispose(); $ms.Dispose()

# ---- 运行时窗口图标用的原始 RGBA（避免引入 PNG 解码依赖）----
$bmp64 = New-IconBitmap 64
$rect64 = New-Object System.Drawing.Rectangle 0, 0, 64, 64
$locked = $bmp64.LockBits($rect64, [System.Drawing.Imaging.ImageLockMode]::ReadOnly, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
$stride = $locked.Stride
$raw = New-Object byte[] ($stride * 64)
[System.Runtime.InteropServices.Marshal]::Copy($locked.Scan0, $raw, 0, $raw.Length)
$bmp64.UnlockBits($locked)
$bmp64.Dispose()

$rgba = New-Object byte[] (64 * 64 * 4)
for ($y = 0; $y -lt 64; $y++) {
    for ($x = 0; $x -lt 64; $x++) {
        $i = $y * $stride + $x * 4
        $o = ($y * 64 + $x) * 4
        $rgba[$o + 0] = $raw[$i + 2]   # R <- B
        $rgba[$o + 1] = $raw[$i + 1]   # G
        $rgba[$o + 2] = $raw[$i + 0]   # B <- R
        $rgba[$o + 3] = $raw[$i + 3]   # A
    }
}
[IO.File]::WriteAllBytes((Join-Path $outDir 'icon_64.rgba'), $rgba)

Write-Host ""
Write-Host ("[ok] " + $icoPath + "  " + [math]::Round((Get-Item $icoPath).Length / 1KB, 1) + " KB")
Write-Host ("[ok] " + (Join-Path $outDir 'icon_64.rgba') + "  " + $rgba.Length + " B")
Write-Host ("[ok] " + (Join-Path $outDir 'icon_preview.png'))
