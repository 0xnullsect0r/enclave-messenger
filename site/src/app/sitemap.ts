import type { MetadataRoute } from "next";
import { site } from "@/lib/site";

export const PAGES: { path: string; priority: number }[] = [
  { path: "", priority: 1 },
  { path: "/app", priority: 0.9 },
  { path: "/download", priority: 0.8 },
  { path: "/privacy", priority: 0.4 },
  { path: "/delete-account", priority: 0.3 },
];

export default function sitemap(): MetadataRoute.Sitemap {
  return PAGES.map((p) => ({ url: `${site.url}${p.path}`, changeFrequency: "weekly", priority: p.priority }));
}
