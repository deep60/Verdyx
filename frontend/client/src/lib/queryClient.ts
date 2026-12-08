import { QueryClient, QueryFunction } from "@tanstack/react-query";

async function throwIfResNotOk(res: Response) {
  if (!res.ok) {
    const text = (await res.text()) || res.statusText;
    throw new Error(`${res.status}: ${text}`);
  }
}

/**
 * True for a same-origin API path ("/api/..."). Requests carry the session
 * cookie, so they must never go to another site: not "https://…", not a
 * protocol-relative "//host/…", and not a backslash form browsers read as one.
 */
export function isApiPath(url: string): boolean {
  if (!/^\/api(\/|\?|$)/.test(url) || url.includes("\\")) return false;
  for (let i = 0; i < url.length; i++) {
    if (url.charCodeAt(i) < 0x20) return false;
  }
  return true;
}

export async function apiRequest(
  method: string,
  url: string,
  data?: unknown | undefined,
): Promise<Response> {
  if (!isApiPath(url)) {
    throw new Error(`Refusing to send an API request to ${url}`);
  }
  const headers: Record<string, string> = {};
  if (data) headers["Content-Type"] = "application/json";

  const res = await fetch(url, {
    method,
    headers,
    body: data ? JSON.stringify(data) : undefined,
    credentials: "include",
  });

  await throwIfResNotOk(res);
  return res;
}

type UnauthorizedBehavior = "returnNull" | "throw";
export const getQueryFn: <T>(options: {
  on401: UnauthorizedBehavior;
}) => QueryFunction<T> =
  ({ on401: unauthorizedBehavior }) =>
  async ({ queryKey }) => {
    const urlPath = queryKey.join("/") as string;

    const headers: Record<string, string> = {};

    const res = await fetch(urlPath, {
      credentials: "include",
      headers,
    });

    if (unauthorizedBehavior === "returnNull" && res.status === 401) {
      return null;
    }

    await throwIfResNotOk(res);
    return await res.json();
  };

export const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      queryFn: getQueryFn({ on401: "throw" }),
      refetchInterval: false,
      refetchOnWindowFocus: false,
      staleTime: Infinity,
      retry: false,
    },
    mutations: {
      retry: false,
    },
  },
});
