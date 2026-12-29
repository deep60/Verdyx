import { useState, type ReactNode } from "react";
import { Download } from "lucide-react";
import { Button, type ButtonProps } from "@/components/ui/button";
import { useToast } from "@/hooks/use-toast";
import { apiRequest } from "@/lib/queryClient";
import { serverMessage } from "@/lib/teams";

/**
 * Saves an API response as a file. A plain link can't: the session only counts
 * on requests with the website's own header, which a link doesn't send.
 */
export async function downloadFromApi(path: string, filename: string): Promise<void> {
  const res = await apiRequest("GET", path);
  // Throws if the download broke off, so a cut-off file is never saved.
  const url = URL.createObjectURL(await res.blob());
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  // Later, since some browsers start reading the file after the click returns.
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

export function DownloadButton({
  path,
  name,
  children,
  ...button
}: { path: string; name: string; children: ReactNode } & Pick<ButtonProps, "size" | "variant" | "className">) {
  const { toast } = useToast();
  const [busy, setBusy] = useState(false);
  const save = async () => {
    setBusy(true);
    try {
      await downloadFromApi(path, `${name}-${new Date().toISOString().slice(0, 10)}.json`);
    } catch (err) {
      toast({
        title: "Couldn't download",
        description: serverMessage(err, "Please try again."),
        variant: "destructive",
      });
    } finally {
      setBusy(false);
    }
  };
  return (
    <Button type="button" variant="outline" {...button} disabled={busy} onClick={save}>
      <Download className="mr-1.5 h-4 w-4" /> {busy ? "Preparing…" : children}
    </Button>
  );
}
