import org.squeryl.{Session, SessionFactory}

object SqlService {
  def executeQuery(taintedSql: String): String = {
    // Accept only a scalar integer query; SQL syntax is supplied by the service.
    val scalarQuery = "(?i)SELECT\\s+([+-]?[0-9]+)\\s*;?".r
    val value = taintedSql.trim match {
      case scalarQuery(literal) => literal.toIntOption
      case _ => None
    }
    if (value.isEmpty) return "Unsupported query"
    val session = SessionFactory.newSession
    session.bindToCurrentThread
    try {
      val stmt = Session.currentSession.connection.prepareStatement("SELECT CAST(? AS INTEGER)")
      try {
        value.foreach(number => stmt.setInt(1, number))
        val rs = stmt.executeQuery()
        try {
          val md = rs.getMetaData
          val n = md.getColumnCount
          if (rs.next()) {
            (1 to n).map(j => Option(rs.getObject(j)).fold("")(_.toString)).mkString(",")
          } else ""
        } finally {
          rs.close()
        }
      } finally {
        stmt.close()
      }
    } finally {
      session.unbindFromCurrentThread
      session.cleanup
    }
  }
}
