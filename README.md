# Security-Aware SDN & Dynamic Quarantine

A software-defined networking experiment combining service slicing, traffic monitoring and selective remediation in an emulated Open vSwitch environment.

**Academic team project · University of Naples Federico II · July 2026**

**Authors:** Alessia Abbagnano, Alessandro Coppola.

## Overview

The network emulates three traffic classes: best effort, premium trusted traffic and quarantine. A monitoring node (SOC) observes mirrored traffic, assigns context-aware risk scores and triggers bandwidth-limited quarantine or selective blocking. The design aims to preserve legitimate communication while mitigating suspicious flows.

## Technology

Python · Mininet · Open vSwitch · OpenFlow 1.3 · Scapy · Linux HTB · iPerf

## Files

- [run_security_slicing_contextual_q80.py](run_security_slicing_contextual_q80.py) — network topology, QoS configuration, experiment orchestration and logging.
- [policy_soc_contextual_q80.py](policy_soc_contextual_q80.py) — risk scoring and dynamic remediation.
- [technical-report.pdf](technical-report.pdf) — design, experiments and validation.

## Reproduction

The original report documents the Ubuntu 22.04 VM environment, dependencies and execution procedure. Use an isolated, authorized lab environment; the simulation changes local virtual-switch configuration. The report contains the original experimental instructions.

## Attribution

Collaborative university project. Both authors are credited. Student registration numbers were removed from the public-facing report; the technical content remains unchanged.
