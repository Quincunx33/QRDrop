import { createFileRoute } from "@tanstack/react-router";
import { QrDropHost } from "@/qrdrop/host";

export const Route = createFileRoute("/s/$token")({ component: QrDropHost });
