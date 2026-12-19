import { useMemo } from "react";
import Chart from "react-apexcharts";
import type { ApexOptions } from "apexcharts";
import { useThemeMode } from "@/lib/theme";

export type TrendSeriesItem = {
  name: string;
  data: number[];
  color?: string;
};

/** High-contrast ApexCharts area/bar trend chart reactive to Pure Light and Deep Black themes. */
export function TrendAreaChart({
  categories,
  series,
  mode = "auto",
  height = 200,
  showLegend = true,
  rotateLabels = false,
  emptyLabel = "No time-series data yet.",
}: {
  categories: string[];
  series: TrendSeriesItem[];
  mode?: "auto" | "area" | "bar";
  height?: number;
  showLegend?: boolean;
  rotateLabels?: boolean;
  emptyLabel?: string;
}) {
  const themeMode = useThemeMode();
  const isDark = themeMode === "dark";
  const resolvedType =
    mode === "auto" ? (categories.length <= 1 ? "bar" : "area") : mode;

  const colors = useMemo(() => {
    const defaults = isDark
      ? ["#fb7185", "#fb923c", "#818cf8", "#fafafa", "#a1a1aa"]
      : ["#dc2626", "#c2410c", "#4338ca", "#09090b", "#52525b"];
    return series.map((s, i) => s.color || defaults[i % defaults.length]);
  }, [series, isDark]);

  const axisColor = isDark ? "#a1a1aa" : "#52525b";
  const gridColor = isDark ? "#1e1e23" : "#e4e4e7";

  const options: ApexOptions = useMemo(
    () => ({
      chart: {
        type: resolvedType,
        toolbar: { show: false },
        fontFamily: "inherit",
        background: "transparent",
        zoom: { enabled: false },
        animations: { enabled: true },
      },
      theme: { mode: isDark ? "dark" : "light" },
      colors,
      plotOptions: {
        bar: { borderRadius: 4, columnWidth: "48%" },
      },
      stroke: { curve: "smooth", width: resolvedType === "bar" ? 0 : 2.25 },
      fill:
        resolvedType === "bar"
          ? { opacity: 0.92 }
          : { type: "gradient", gradient: { opacityFrom: isDark ? 0.28 : 0.2, opacityTo: 0.02 } },
      markers: {
        size: resolvedType === "area" && categories.length <= 8 ? 4 : 0,
        strokeWidth: 2,
        strokeColors: isDark ? "#09090b" : "#ffffff",
        hover: { size: 6 },
      },
      dataLabels: { enabled: false },
      legend: {
        show: showLegend,
        position: "top",
        horizontalAlign: "left",
        fontSize: "12px",
        fontWeight: 600,
        labels: { colors: isDark ? "#a1a1aa" : "#52525b" },
      },
      grid: {
        borderColor: gridColor,
        strokeDashArray: 4,
        xaxis: { lines: { show: false } },
        padding: { left: 10, right: 12, top: 4, bottom: 2 },
      },
      xaxis: {
        categories,
        tickPlacement: resolvedType === "bar" ? "between" : "on",
        labels: {
          rotate: rotateLabels || categories.length > 7 ? -22 : 0,
          hideOverlappingLabels: categories.length > 6,
          style: { colors: axisColor, fontSize: "11px", fontWeight: 500 },
        },
        axisBorder: { color: gridColor },
        axisTicks: { show: false },
      },
      yaxis: {
        min: 0,
        tickAmount: 4,
        forceNiceScale: true,
        labels: {
          style: { colors: axisColor, fontSize: "11px", fontWeight: 500 },
          formatter: (v) => String(Math.round(v)),
        },
      },
      tooltip: {
        theme: isDark ? "dark" : "light",
        style: { fontSize: "12px" },
      },
    }),
    [resolvedType, isDark, colors, categories, showLegend, rotateLabels, axisColor, gridColor],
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
      key={`${themeMode}-${resolvedType}-${categories.length}`}
      options={options}
      series={series.map((s) => ({ name: s.name, data: s.data }))}
      type={resolvedType}
      height={height}
    />
  );
}
