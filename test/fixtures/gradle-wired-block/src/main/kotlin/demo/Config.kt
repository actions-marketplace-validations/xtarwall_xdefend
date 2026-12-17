package demo

import com.xtarwall.xdefend.Mode
import com.xtarwall.xdefend.Options
import com.xtarwall.xdefend.XDefend
import com.xtarwall.xdefend.servlet.XDefendFilter
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration

@Configuration
class Config {
    @Bean
    fun filter() = XDefendFilter(XDefend.create(Options().mode(Mode.BLOCK)))
}
