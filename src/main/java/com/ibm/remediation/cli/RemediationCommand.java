package com.ibm.remediation.cli;

import org.springframework.stereotype.Component;
import picocli.CommandLine.Command;

@Component
@Command(name = "remediate", mixinStandardHelpOptions = true, version = "1.0",
         subcommands = {
             PlanCommand.class,
             ApplyCommand.class,
             PrCommand.class
         })
public class RemediationCommand {
}
