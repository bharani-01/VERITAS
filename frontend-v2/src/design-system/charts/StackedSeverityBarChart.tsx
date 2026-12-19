import { useMemo } from "react";
import Chart from "react-apexcharts";
import type { ApexOptions } from "apexcharts";
import { useThemeMode } from "@/lib/theme";

export function StackedSeverityBarChart({
  categories,
  series,
  stacked = true,
  distributed = false,
  height = 200,
  colorsOverride,
  emptyLabel = "No breakdown data available yet.",
}: {
  categories: string[];
  series: { name: string; data: number[] }[];
  stacked?: boolean;
  distributed?: boolean;
  height?: number;
  colorsOverride?: string[];
  emptyLabel?: string;
}) {
  const themeMode = useThemeMode();
  const isDark = themeMode === "dark";

  const colors = useMemo(() => {
    if (colorsOverride?.length) return colorsOverride;
    return isDark
      ? ["#fb7185", "#fb923c", "#818cf8", "#fafafa", "#a1a1aa"]
      : ["#dc2626", "#c2410c", "#4338ca", "#09090b", "#52525b"];
  }, [colorsOverride, isDark]);

  const axisColor = isDark ? "#a1a1aa" : "#52525b";
  const labelColor = isDark ? "#fafafa" : "#09090b";
  const gridColor = isDark ? "#1e1e23" : "#e4e4e7";

  const options: ApexOptions = useMemo(
    () => ({
      chart: {
        type: "bar",
        stacked,
        toolbar: { show: false },
        fontFamily: "inherit",
        background: "transparent",
      },
      theme: { mode: isDark ? "dark" : "light" },
      colors,
      plotOptions: {
        bar: {
          horizontal: true,
          distributed,
          borderRadius: 4,
          barHeight: "56%",
        },
      },
      stroke: { width: 1, colors: [isDark ? "#09090b" : "#ffffff"] },
      dataLabels: { enabled: false },
      legend: {
        show: !distributed && series.length > 1,
        position: "top",
        horizontalAlign: "left",
        fontSize: "12px",
        fontWeight: 600,
        labels: { colors: isDark ? "#a1a1aa" : "#52525b" },
      },
      grid: {
        borderColor: gridColor,
        strokeDashArray: 4,
        xaxis: { lines: { show: true } },
        yaxis: { lines: { show: false } },
      },
      xaxis: {
        categories,
        labels: {
          style: { colors: axisColor, fontSize: "11px" },
          formatter: (v) => String(Math.round(Number(v))),
        },
        axisBorder: { color: gridColor },
        axisTicks: { show: false },
      },
      yaxis: {
        labels: {
          maxWidth: 120,
          style: { colors: labelColor, fontSize: "12px", fontWeight: 600 },
        },
      },
      tooltip: { theme: isDark ? "dark" : "light" },
    }),
    [stacked, distributed, isDark, colors, series.length, gridColor, categories, axisColor, labelColor],
  );

  if (categories.length === 0) {
    return (
      <div
        className="flex items-center justify-center rounded-[6px] border border-dashed border-[var(--border-subtle)] text-[12.5px] text-[var(--text-muted)]"
        style={{ minHeight: height }}
      >
        {emptyLabel}
      </div>
    );
  }

  return (
    <Chart
      key={`${themeMode}-${stacked}-${categories.length}`}
      options={options}
      series={series}
      type="bar"
      height={height}
    />
  );
}
