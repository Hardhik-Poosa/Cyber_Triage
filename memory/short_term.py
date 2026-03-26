from typing import Dict, List


class ShortTermMemory:
    """Stores the current triage session state with findings from multiple agents."""
    
    def __init__(self) -> None:
        """Initialize session state with an empty findings dictionary."""
        self._findings: Dict[str, List[str]] = {}
    
    def add_finding(self, agent_name: str, finding: str) -> None:
        """
        Add a finding from a specific agent.
        
        Args:
            agent_name: Name of the agent reporting the finding
            finding: The finding description/data
        """
        if not agent_name or not agent_name.strip():
            raise ValueError("Agent name cannot be empty.")
        
        if not finding or not finding.strip():
            raise ValueError("Finding cannot be empty.")
        
        agent_name = agent_name.strip()
        finding = finding.strip()
        
        if agent_name not in self._findings:
            self._findings[agent_name] = []
        
        self._findings[agent_name].append(finding)
    
    def get_all_findings(self) -> Dict[str, List[str]]:
        """
        Get all findings grouped by agent name.
        
        Returns:
            Dictionary with agent names as keys and lists of findings as values
        """
        return dict(self._findings)
    
    def get_summary(self) -> str:
        """
        Get a formatted string summary of all findings.
        
        Returns:
            A formatted string with findings organized by agent
        """
        if not self._findings:
            return "No findings recorded in this session."
        
        summary_lines = ["=== TRIAGE SESSION SUMMARY ===\n"]
        
        for agent_name in sorted(self._findings.keys()):
            summary_lines.append(f"{agent_name}:")
            for i, finding in enumerate(self._findings[agent_name], 1):
                summary_lines.append(f"  {i}. {finding}")
            summary_lines.append("")
        
        return "\n".join(summary_lines)
    
    def clear(self) -> None:
        """Reset the session state by clearing all findings."""
        self._findings = {}


if __name__ == "__main__":
    # Test the ShortTermMemory class
    memory = ShortTermMemory()
    
    # Add mock findings from different agents
    memory.add_finding("threat_intel", "Identified IP 192.168.1.100 as known malicious actor")
    memory.add_finding("threat_intel", "Associated with APT group: FancyBear")
    
    memory.add_finding("log_analysis", "Found 150 failed SSH login attempts from source IP")
    memory.add_finding("log_analysis", "Attack pattern matches brute force signature")
    
    memory.add_finding("kb_agent", "Recommend implementing account lockout policy")
    memory.add_finding("kb_agent", "Enable MFA for all administrative accounts")
    
    memory.add_finding("orchestrator", "Incident severity: HIGH")
    memory.add_finding("orchestrator", "Recommended action: Isolate affected systems")
    
    # Print the summary
    print(memory.get_summary())
    
    # Also show all findings programmatically
    print("\nAll findings (programmatic access):")
    all_findings = memory.get_all_findings()
    for agent, findings in all_findings.items():
        print(f"{agent}: {len(findings)} finding(s)")
