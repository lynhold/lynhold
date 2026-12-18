// ============================================================
// 隐私路由器 · Pi 5 原型外壳（P0，D42）
//
// OpenSCAD，单位 mm。
// 打印建议：PETG，0.2 mm 层高，4 圈外壁；底壳正放打印，顶盖用 part = "lid"
// 导出（已翻转成顶面朝下的打印姿态）。
//
// 板子坐标取自 Raspberry Pi 5 官方机械图（RP-008347-DS）：
//   板 85 × 56，圆角 3；安装孔距 58 × 49，离边 3.5，孔径 2.7；
//   USB-C 中心 11.2，micro HDMI 中心 25.8 / 39.2（在 y = 0 的长边）；
//   网口中心 10.2，两组 USB 中心 29.1 / 47（在 x = 85 的短边）。
// 未从图上核实、按估计给出的：microSD 位置、各接口开口的宽高、电源键位置。
// 打印前请拿实物再核对一遍。
//
// 坐标系：板子左下角为原点（USB-C 所在长边是 y = 0，网口所在短边是 x = 85）。
// 正面 = y 最大的一侧（GPIO 一侧），只有一个状态灯孔。
//
// 装配：
//   M2.5 × 12 盘头螺丝 × 4，从底部穿过支撑柱和主板，拧进顶盖的压板柱；
//   5 mm RGB LED（或 3 mm 导光柱）接 GPIO，加限流电阻；
//   脚垫 Ø8 × 0.8 × 4；可选防拆贴纸 Ø12。
// ============================================================

part = "both";          // "base" 底壳 | "lid" 顶盖（打印姿态）| "both" 装配预览
$fn = 48;

// ---- 板子（官方机械图）----
pcb      = [85, 56];
pcb_t    = 1.5;
pcb_r    = 3;
holes    = [[3.5, 3.5], [61.5, 3.5], [3.5, 52.5], [61.5, 52.5]];
usbc_x   = 11.2;            // y = 0 长边
hdmi_x   = [25.8, 39.2];    // y = 0 长边
eth_y    = 10.2;            // x = 85 短边
usb_y    = [29.1, 47];      // x = 85 短边
sd_y     = 28;              // x = 0 短边，板子下方（估计值，请核对）

// ---- 接口开口（宽 × 高，含余量；估计值）----
eth_open     = [16.5, 14.0];
usb_open     = [15.0, 16.5];
usbc_open    = [10.0, 4.5];
hdmi_open_sz = [8.0, 4.5];

// ---- 外壳 ----
wall      = 2.4;
floor_t   = 2.4;
lid_t     = 2.4;
gap_left  = 4.0;   // microSD 一侧：卡完全包在壳内
gap_right = 2.0;   // 网口、USB 略伸出板边
gap_front = 1.0;   // USB-C 一侧
gap_back  = 3.0;   // GPIO 一侧，留出接状态灯的线
standoff_h = 5.0;
above_pcb  = 20.0; // 板面以上净空：USB 堆叠约 16 mm，加上顶盖止口
corner_r   = 4.0;
fit        = 0.25; // 顶盖止口与壳壁的间隙
lip_h      = 3.0;
pillar_d   = 5.0;  // 顶盖压板柱直径；GPIO 一侧离排针很近，打印前请核对

// ---- 选项 ----
hdmi_open   = false; // 默认不开 HDMI 孔（无头运行）
sd_access   = false; // 默认不开 SD 卡口：要拆壳才能取卡
sma_count   = 0;     // 外置天线 SMA 孔（0 / 1 / 2），开在 microSD 一侧
led_hole_d  = 5.2;   // 正面状态灯孔
vents       = true;
seal_recess = true;  // 底部一颗螺丝周围的防拆贴纸凹槽
port_labels = true;  // 网口上方刻 UPLINK

// ---- 推导尺寸 ----
inner   = [gap_left + pcb[0] + gap_right, gap_front + pcb[1] + gap_back]; // 91 × 60
inner_h = standoff_h + pcb_t + above_pcb;                                   // 26.5
outer   = [inner[0] + 2 * wall, inner[1] + 2 * wall];                       // 95.8 × 64.8
base_h  = floor_t + inner_h;                                                // 28.9；总高 31.3

bx = wall + gap_left;        // 板子原点在外壳坐标里的位置
by = wall + gap_front;
bz = floor_t + standoff_h;   // 板子底面
board_top = bz + pcb_t;

echo(str("外形 ", outer[0], " × ", outer[1], " × ", base_h + lid_t, " mm"));

module rbox(size, r, h) {
    linear_extrude(h) offset(r = r) offset(r = -r) square(size);
}

module base() {
    difference() {
        union() {
            difference() {
                rbox(outer, corner_r, base_h);
                translate([wall, wall, floor_t])
                    rbox(inner, max(corner_r - wall, 0.5), base_h);
            }
            // 主板支撑柱
            for (h = holes)
                translate([bx + h[0], by + h[1], 0]) cylinder(d = 6, h = bz);
        }

        // 螺丝孔 + 底部沉孔
        for (h = holes)
            translate([bx + h[0], by + h[1], -1]) {
                cylinder(d = 2.9, h = bz + 2);
                cylinder(d = 5.6, h = 1 + 2.6);
            }

        // 网口、USB（x 最大的短边）
        translate([outer[0] - wall - 1, by + eth_y - eth_open[0] / 2, board_top - 0.5])
            cube([wall + 2, eth_open[0], eth_open[1]]);
        for (y = usb_y)
            translate([outer[0] - wall - 1, by + y - usb_open[0] / 2, board_top - 0.5])
                cube([wall + 2, usb_open[0], usb_open[1]]);

        // USB-C 电源（y = 0 长边）
        translate([bx + usbc_x - usbc_open[0] / 2, -1, board_top - 0.6])
            cube([usbc_open[0], wall + 2, usbc_open[1]]);

        if (hdmi_open)
            for (x = hdmi_x)
                translate([bx + x - hdmi_open_sz[0] / 2, -1, board_top - 0.6])
                    cube([hdmi_open_sz[0], wall + 2, hdmi_open_sz[1]]);

        if (sd_access)
            translate([-1, by + sd_y - 7, bz - 3.2]) cube([wall + 2, 14, 3.2]);

        // 外置天线 SMA（x = 0 一侧）
        if (sma_count > 0)
            for (i = [0 : sma_count - 1])
                translate([-1, by + pcb[1] / 2 + (i - (sma_count - 1) / 2) * 22, bz + 10])
                    rotate([0, 90, 0]) cylinder(d = 6.6, h = wall + 2);

        // 正面状态灯（y 最大的长边）
        translate([outer[0] / 2, outer[1] - wall - 1, floor_t + inner_h * 0.55])
            rotate([-90, 0, 0]) cylinder(d = led_hole_d, h = wall + 2);

        // 两条长边下部的进风槽
        if (vents)
            for (side = [0, 1])
                for (i = [0 : 7])
                    translate([bx + 30 + i * 5, side == 0 ? -1 : outer[1] - wall - 1, floor_t + 1.5])
                        cube([2.2, wall + 2, standoff_h - 0.5]);

        // 网口上方刻字
        if (port_labels)
            translate([outer[0] - 0.6, by + eth_y, board_top + eth_open[1] + 1.5])
                rotate([90, 0, 90])
                    linear_extrude(1) text("UPLINK", size = 3.2, halign = "center", valign = "bottom");

        // 防拆贴纸凹槽（盖住一颗底部螺丝）
        if (seal_recess)
            translate([bx + holes[0][0], by + holes[0][1], -0.01]) cylinder(d = 12, h = 0.41);

        // 脚垫凹槽
        for (p = [[22, 7], [22, outer[1] - 7], [outer[0] - 7, 7], [outer[0] - 7, outer[1] - 7]])
            translate([p[0], p[1], -0.01]) cylinder(d = 8.4, h = 0.81);
    }
}

module lid_in_place() {
    z0 = base_h;
    difference() {
        union() {
            translate([0, 0, z0]) rbox(outer, corner_r, lid_t);
            // 止口：插进壳壁内侧定位
            translate([wall + fit, wall + fit, z0 - lip_h])
                difference() {
                    rbox([inner[0] - 2 * fit, inner[1] - 2 * fit], max(corner_r - wall, 0.5), lip_h + 0.01);
                    translate([1.6, 1.6, -1])
                        rbox([inner[0] - 2 * fit - 3.2, inner[1] - 2 * fit - 3.2], 0.5, lip_h + 2);
                }
            // 压板柱：从顶盖压到板面，螺丝从底部拧进来
            for (h = holes)
                translate([bx + h[0], by + h[1], board_top + 0.2])
                    cylinder(d = pillar_d, h = z0 - board_top - 0.2 + 0.01);
        }
        for (h = holes)
            translate([bx + h[0], by + h[1], board_top]) cylinder(d = 2.2, h = 9);
        // 顶部出风槽（主动散热器上方）
        if (vents)
            for (i = [0 : 8])
                translate([bx + 18 + i * 5, by + 12, z0 - 1]) cube([2.2, 32, lid_t + 2]);
    }
}

module lid() {
    if (part == "lid")
        translate([0, outer[1], base_h + lid_t]) rotate([180, 0, 0]) lid_in_place();
    else
        lid_in_place();
}

if (part == "base") {
    base();
} else if (part == "lid") {
    lid();
} else {
    base();
    %translate([bx, by, bz]) rbox(pcb, pcb_r, pcb_t);
    color("SlateGray", 0.5) lid();
}
