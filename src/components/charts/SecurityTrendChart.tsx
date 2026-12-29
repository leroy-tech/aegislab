import type { TrendPoint } from '../../data/intelligenceDemo';

export interface SecurityTrendChartProps {
  data: TrendPoint[];
}

export function SecurityTrendChart({ data }: SecurityTrendChartProps) {
  const width = 560;
  const height = 180;
  const padLeft = 34;
  const padRight = 16;
  const padTop = 16;
  const padBottom = 28;
  const innerW = width - padLeft - padRight;
  const innerH = height - padTop - padBottom;

  const maxVal = Math.max(
    10,
    ...data.flatMap((d) => [d.observations, d.mitigated, d.criticalHigh]),
  );
  const roundedMax = Math.ceil(maxVal / 10) * 10;

  const xFor = (idx: number) =>
    data.length <= 1 ? padLeft + innerW / 2 : padLeft + (idx / (data.length - 1)) * innerW;
  const yFor = (val: number) => padTop + innerH - (val / roundedMax) * innerH;

  const polyline = (getter: (d: TrendPoint) => number) =>
    data.map((point, idx) => `${xFor(idx).toFixed(1)},${yFor(getter(point)).toFixed(1)}`).join(' ');

  const ticks = [0, roundedMax / 2, roundedMax];

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-4 text-[11.5px] text-[var(--ink-muted)]">
        <span className="inline-flex items-center gap-1.5">
          <span className="w-3 h-0.5 bg-[var(--chart-1)] inline-block" aria-hidden="true" />
          Observations (Demo)
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="w-3 h-0.5 bg-[var(--status-nominal)] inline-block" aria-hidden="true" />
          Mitigated (Demo)
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="w-3 h-0.5 bg-[var(--chart-4)] inline-block" aria-hidden="true" />
          Critical / High (Demo)
        </span>
      </div>

      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="w-full h-auto block"
        role="img"
        aria-label="Illustrative 6-week observation, mitigation, and critical/high trend chart"
      >
        {ticks.map((tick) => {
          const y = yFor(tick);
          return (
            <g key={tick}>
              <line
                x1={padLeft}
                y1={y}
                x2={width - padRight}
                y2={y}
                stroke="var(--border-subtle)"
                strokeWidth="1"
              />
              <text
                x={padLeft - 8}
                y={y + 3.5}
                textAnchor="end"
                fill="var(--ink-muted)"
                fontSize="10"
                fontFamily="var(--font-mono)"
              >
                {tick}
              </text>
            </g>
          );
        })}

        <polyline
          fill="none"
          stroke="var(--chart-1)"
          strokeWidth="2"
          points={polyline((d) => d.observations)}
        />
        <polyline
          fill="none"
          stroke="var(--status-nominal)"
          strokeWidth="1.75"
          points={polyline((d) => d.mitigated)}
        />
        <polyline
          fill="none"
          stroke="var(--chart-4)"
          strokeWidth="1.75"
          strokeDasharray="4 3"
          points={polyline((d) => d.criticalHigh)}
        />

        {data.map((point, idx) => (
          <g key={point.label}>
            <circle cx={xFor(idx)} cy={yFor(point.observations)} r="2.75" fill="var(--chart-1)" />
            <circle cx={xFor(idx)} cy={yFor(point.mitigated)} r="2.5" fill="var(--status-nominal)" />
            <circle cx={xFor(idx)} cy={yFor(point.criticalHigh)} r="2.5" fill="var(--chart-4)" />
            <text
              x={xFor(idx)}
              y={height - 8}
              textAnchor="middle"
              fill="var(--ink-muted)"
              fontSize="10"
              fontFamily="var(--font-mono)"
            >
              {point.label}
            </text>
          </g>
        ))}
      </svg>
    </div>
  );
}
