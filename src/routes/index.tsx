import { createFileRoute } from "@tanstack/react-router";
import { QrDropHost } from "@/qrdrop/host";

export const Route = createFileRoute("/")({ component: QrDropHost });
